import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { ControlLibrary, RenderError, assertUniqueNames, splitStatements } from "../lib/control-renderer.js";
import { CONTROL_LIBRARY_DIR } from "../lib/shield-stack.js";

// A small library in a temp directory, so the failure cases do not depend on the real files.
function library(files: Record<string, string>, artifacts: string): ControlLibrary {
  const dir = mkdtempSync(join(tmpdir(), "shield-lib-"));
  mkdirSync(join(dir, "cedar"));
  for (const [name, text] of Object.entries(files)) writeFileSync(join(dir, name), text);
  writeFileSync(join(dir, "catalog.yaml"), `version: v1\nparameters:\n  gateway_arn:\n    description: x\n  memory_arn:\n    description: x\nartifacts:\n${artifacts}`);
  return new ControlLibrary(dir);
}

const ONE = `  - id: one\n    file: cedar/one.cedar\n    kind: policy\n    api_target: definition.cedar\n    validation_mode: FAIL_ON_ANY_FINDINGS\n    params: [gateway_arn]\n    owasp: []\n`;
const STATEMENT = `// comment; with a semicolon\n@id("one-permit")\npermit (principal, action, resource == AgentCore::Gateway::"<<gateway_arn>>");\n`;

describe("control renderer (same rules as control-library/renderer.py)", () => {
  it("replaces only <<name>> and leaves IAM variables byte for byte", () => {
    const lib = library({ "cedar/one.cedar": `${STATEMENT}// \${aws:PrincipalTag/team} stays\n` }, ONE);
    const out = lib.render("one", { gateway_arn: "arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/g-1" });
    expect(out.text).toContain('Gateway::"arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/g-1"');
    expect(out.text).toContain("${aws:PrincipalTag/team}");
    expect(out.text).not.toContain("<<");
  });

  it("does not rescan a value for tokens (one pass)", () => {
    const lib = library({ "cedar/one.cedar": STATEMENT }, ONE);
    expect(() => lib.render("one", { gateway_arn: "<<memory_arn>>" })).toThrow(RenderError); // unsafe value
  });

  it.each([
    ["an unknown artifact", () => library({ "cedar/one.cedar": STATEMENT }, ONE).render("nope", {})],
    ["a missing value", () => library({ "cedar/one.cedar": STATEMENT }, ONE).render("one", {})],
    ["an undeclared parameter", () => library({ "cedar/one.cedar": STATEMENT }, ONE).render("one", { gateway_arn: "arn:aws:x:::y", other: "v" })],
    ["an unsafe value", () => library({ "cedar/one.cedar": STATEMENT }, ONE).render("one", { gateway_arn: 'a"b' })],
    ["an empty value", () => library({ "cedar/one.cedar": STATEMENT }, ONE).render("one", { gateway_arn: "" })],
    ["a malformed token", () => library({ "cedar/one.cedar": STATEMENT.replace("<<gateway_arn>>", "<<Gateway_Arn>>") }, ONE).render("one", { gateway_arn: "a" })],
    ["a token missing from the catalog", () => library({ "cedar/one.cedar": STATEMENT.replace("<<gateway_arn>>", "<<memory_arn>>") }, ONE).render("one", { memory_arn: "m" })],
    ["a catalog parameter the file does not use", () => library({ "cedar/one.cedar": STATEMENT.replace("<<gateway_arn>>", "x") }, ONE).render("one", { gateway_arn: "a" })],
  ])("fails closed on %s", (_label, run) => {
    expect(run).toThrow();
  });

  it("splits policies into statements and names them from the @id", () => {
    const lib = library({ "cedar/one.cedar": `${STATEMENT}@id("two-forbid")\nforbid (principal, action, resource);\n` }, ONE);
    const out = lib.render("one", { gateway_arn: "a" });
    expect(out.statements.map((s) => s.name)).toEqual(["one_permit", "two_forbid"]);
    expect(out.statements.every((s) => s.statement.endsWith(";") && !s.statement.includes("//"))).toBe(true);
  });

  it("rejects a statement without an @id and duplicate names", () => {
    expect(() => library({ "cedar/one.cedar": "permit (principal, action, resource);\n" }, ONE.replace("[gateway_arn]", "[]")).render("one", {})).toThrow(RenderError);
    const lib = library({ "cedar/one.cedar": `${STATEMENT}${STATEMENT}` }, ONE);
    expect(() => assertUniqueNames(lib.render("one", { gateway_arn: "a" }).statements)).toThrow(/two policies/);
  });

  it("splits like the Terraform module: comment lines dropped, split on semicolons", () => {
    expect(splitStatements("// a; b\n@id(\"x\")\npermit (a);\n// c\nforbid (b);\n")).toEqual(['@id("x")\npermit (a);', "forbid (b);"]);
  });
});

describe("the real control library", () => {
  const lib = new ControlLibrary(CONTROL_LIBRARY_DIR);
  const gatewayArn = "arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/shield-mcp-abc123";

  it("renders every policy artifact into valid, unique statement names", () => {
    const policies = lib.artifactIds().filter((id) => lib.artifact(id).kind === "policy");
    expect(policies).toHaveLength(4);
    const statements = policies.flatMap((id) => lib.render(id, { gateway_arn: gatewayArn }).statements);
    // Every @id in a policy file becomes one statement.\n    const ids = policies.flatMap((id) => [...readFileSync(join(CONTROL_LIBRARY_DIR, lib.artifact(id).file), "utf-8").matchAll(/@id\("([^"]+)"\)/g)]);\n    expect(statements).toHaveLength(ids.length);
    expect(() => assertUniqueNames(statements)).not.toThrow();
    expect(statements.every((s) => !s.statement.includes("<<") && s.statement.includes(gatewayArn))).toBe(true);
  });

  it("uses FAIL_ON_ANY_FINDINGS on every policy, and IGNORE_ALL_FINDINGS only for guardrails", () => {
    for (const id of lib.artifactIds()) {
      const a = lib.artifact(id);
      if (a.kind === "policy") expect(a.validationMode).toBe(a.file.startsWith("guardrails/") ? "IGNORE_ALL_FINDINGS" : "FAIL_ON_ANY_FINDINGS");
    }
  });
});
