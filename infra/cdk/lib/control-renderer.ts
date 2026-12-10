// Renders control-library artifacts with the same rules as control-library/renderer.py and
// infra/terraform/modules/control-renderer:
//
// - Only <<name>> tokens are replaced. IAM variables such as ${aws:PrincipalTag/x} stay byte for byte.
// - One pass: each token is resolved once, so a value is never rescanned for tokens.
// - Fail closed: an unknown artifact, an undeclared or unsafe parameter, a malformed token, an
//   unresolved token or a catalog that disagrees with the file throws, and nothing is rendered.
//
// Policy artifacts are also split into statements (comments removed, split on ";"), because AgentCore
// stores one Cedar statement per policy. The statement name is the @id with hyphens turned into underscores.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { Token } from "aws-cdk-lib";
import { parse } from "yaml";

const TOKEN = /<<([a-z][a-z0-9_]*)>>/g;
const SENTINEL_LIKE = /<<[^<>\r\n]*>>/g;
const WELL_FORMED = /^<<[a-z][a-z0-9_]*>>$/;
const SAFE_VALUE = /^[A-Za-z0-9:/_.,*@+=-]+$/;
const STATEMENT_ID = /@id\("([^"]+)"\)/;

export class RenderError extends Error {}

export interface Artifact {
  readonly id: string;
  readonly file: string;
  readonly kind: string;
  readonly apiTarget: string;
  readonly validationMode: string | null;
  readonly params: readonly string[];
  readonly owasp: readonly string[];
}

export interface Statement {
  /** The @id of the statement, for example `refund-permit-under-threshold`. */
  readonly id: string;
  /** The @id with hyphens turned into underscores. The AgentCore policy takes this as its name. */
  readonly name: string;
  readonly statement: string;
}

export interface Rendered {
  readonly artifact: Artifact;
  readonly text: string;
  readonly statements: readonly Statement[];
}

export class ControlLibrary {
  private readonly declared: ReadonlySet<string>;
  private readonly byId: ReadonlyMap<string, Artifact>;

  constructor(readonly dir: string) {
    const catalog = parse(readFileSync(join(dir, "catalog.yaml"), "utf-8")) as {
      parameters?: Record<string, unknown>;
      artifacts: Array<Record<string, unknown>>;
    };
    this.declared = new Set(Object.keys(catalog.parameters ?? {}));
    this.byId = new Map(
      catalog.artifacts.map((a) => [
        String(a.id),
        {
          id: String(a.id),
          file: String(a.file),
          kind: String(a.kind),
          apiTarget: String(a.api_target),
          validationMode: (a.validation_mode as string | null) ?? null,
          params: ((a.params as string[] | undefined) ?? []).slice(),
          owasp: ((a.owasp as string[] | undefined) ?? []).slice(),
        },
      ]),
    );
  }

  artifactIds(): string[] {
    return [...this.byId.keys()];
  }

  artifact(id: string): Artifact {
    const found = this.byId.get(id);
    if (!found) throw new RenderError(`unknown artifact: ${id}`);
    return found;
  }

  /** Render one artifact. ``params`` may hold CDK tokens (a gateway ARN that does not exist yet). */
  render(id: string, params: Readonly<Record<string, string>> = {}): Rendered {
    const artifact = this.artifact(id);
    const raw = readFileSync(join(this.dir, artifact.file), "utf-8");
    const errors: string[] = [];

    for (const [name, value] of Object.entries(params)) {
      if (!/^[a-z][a-z0-9_]*$/.test(name)) errors.push(`invalid parameter name: ${name}`);
      else if (!this.declared.has(name)) errors.push(`parameter ${name} is not declared in catalog.yaml`);
      if (typeof value !== "string" || value === "") errors.push(`empty value for parameter ${name}`);
      else if (!Token.isUnresolved(value) && !SAFE_VALUE.test(value)) errors.push(`unsafe value for parameter ${name}`);
    }
    for (const m of raw.match(SENTINEL_LIKE) ?? []) {
      if (!WELL_FORMED.test(m)) errors.push(`malformed token ${m}`);
    }
    const used = new Set([...raw.matchAll(TOKEN)].map((m) => m[1] as string));
    const wanted = new Set(artifact.params);
    for (const name of used) if (!wanted.has(name)) errors.push(`token <<${name}>> is not listed for ${id} in catalog.yaml`);
    for (const name of wanted) if (!used.has(name)) errors.push(`catalog.yaml lists ${name} for ${id} but the file does not use it`);
    for (const name of used) if (!(name in params)) errors.push(`unresolved token <<${name}>>`);
    if (errors.length > 0) throw new RenderError(`${id}: ${errors.join("; ")}`);

    const substitute = (text: string): string => text.replace(TOKEN, (_all, name: string) => params[name] as string);
    const statements = artifact.kind === "policy" ? splitStatements(raw).map((s) => toStatement(s, substitute)) : [];
    return { artifact, text: substitute(raw), statements };
  }
}

/** Comment lines removed, split on ";", each piece trimmed and closed again with ";". */
export function splitStatements(raw: string): string[] {
  const lines = raw.replace(/\r\n/g, "\n").split("\n").filter((line) => !line.trim().startsWith("//"));
  return lines
    .join("\n")
    .split(";")
    .map((s) => s.trim())
    .filter((s) => s !== "")
    .map((s) => `${s};`);
}

function toStatement(rawStatement: string, substitute: (t: string) => string): Statement {
  const match = STATEMENT_ID.exec(rawStatement);
  if (!match) throw new RenderError("a policy statement has no @id annotation");
  const id = match[1] as string;
  return { id, name: id.replaceAll("-", "_"), statement: substitute(rawStatement) };
}

/** The statement names of several artifacts, which must be unique across them. */
export function assertUniqueNames(statements: readonly Statement[]): void {
  const seen = new Set<string>();
  for (const s of statements) {
    if (!/^[A-Za-z][A-Za-z0-9_]{0,47}$/.test(s.name)) throw new RenderError(`policy name ${s.name} is not valid`);
    if (seen.has(s.name)) throw new RenderError(`two policies are named ${s.name}`);
    seen.add(s.name);
  }
}
