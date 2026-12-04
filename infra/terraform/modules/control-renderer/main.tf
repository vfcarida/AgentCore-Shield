# Renders control-library artifacts for Terraform, with the same rules as control-library/renderer.py:
#
# - Only <<name>> tokens are replaced. IAM variables such as ${aws:PrincipalTag/x} are left
#   byte for byte, because file() never interpolates and the replacement only acts on "<<".
# - One pass: the text is split on "<<" and each piece is resolved once, so a value is never
#   rescanned for tokens.
# - Fail closed: unknown artifacts, undeclared parameters, unsafe values, malformed tokens, and
#   unresolved tokens fail the plan through the output preconditions below.
#
# Policy artifacts are also split into statements (comments stripped, split on ";"), because
# AgentCore stores one Cedar statement per policy. Statement keys come from the raw text, so
# they are known at plan time even when parameter values (for example a gateway ARN) are not.

locals {
  catalog  = yamldecode(file("${var.control_library_dir}/catalog.yaml"))
  declared = keys(try(local.catalog.parameters, {}))

  by_id    = { for a in local.catalog.artifacts : a.id => a }
  selected = { for id in var.artifact_ids : id => local.by_id[id] if contains(keys(local.by_id), id) }
  missing  = [for id in var.artifact_ids : id if !contains(keys(local.by_id), id)]

  raw = { for id, a in local.selected : id => file("${var.control_library_dir}/${a.file}") }

  artifact_params = { for id, a in local.selected : id => toset(coalesce(try(a.params, null), [])) }

  tokens = {
    for id, text in local.raw : id => toset(flatten(regexall("<<([a-z][a-z0-9_]*)>>", text)))
  }
  malformed = {
    for id, text in local.raw : id => [
      for m in regexall("<<[^<>\r\n]*>>", text) : m if length(regexall("^<<[a-z][a-z0-9_]*>>$", m)) == 0
    ]
  }

  # Statements of policy artifacts, from the raw text: comment lines removed, split on ";".
  raw_statements = {
    for id, a in local.selected : id => [
      for s in split(";", join("\n", [
        for line in split("\n", replace(local.raw[id], "\r\n", "\n")) : line if !startswith(trimspace(line), "//")
      ])) : "${trimspace(s)};" if trimspace(s) != ""
    ] if a.kind == "policy"
  }

  # Every text to render: whole files, and each policy statement on its own.
  render_inputs = merge(
    { for id, text in local.raw : "file/${id}" => { id = id, text = text } },
    merge([
      for id, list in local.raw_statements : {
        for i, s in list : "stmt/${id}/${i}" => { id = id, text = s }
      }
    ]...),
  )

  # Single-pass substitution. Piece 0 precedes the first "<<". Every later piece starts right
  # after a "<<"; if it begins with "name>>" and name is a parameter of this artifact, the token
  # is replaced, otherwise "<<" is restored and the unresolved check below fails the plan.
  rendered = {
    for key, item in local.render_inputs : key => join("", concat(
      [split("<<", item.text)[0]],
      [
        for piece in slice(split("<<", item.text), 1, length(split("<<", item.text))) : (
          can(regex("^[a-z][a-z0-9_]*>>", piece)) &&
          contains(local.artifact_params[item.id], regex("^([a-z][a-z0-9_]*)>>", piece)[0]) &&
          contains(keys(var.params), regex("^([a-z][a-z0-9_]*)>>", piece)[0])
          ? "${var.params[regex("^([a-z][a-z0-9_]*)>>", piece)[0]]}${trimprefix(piece, "${regex("^([a-z][a-z0-9_]*)>>", piece)[0]}>>")}"
          : "<<${piece}"
        )
      ],
    ))
  }

  files = { for id in keys(local.selected) : id => local.rendered["file/${id}"] }

  statements = {
    for id, list in local.raw_statements : id => [
      for i, s in list : {
        id        = regex("@id\\(\"([^\"]+)\"\\)", s)[0]
        name      = replace(regex("@id\\(\"([^\"]+)\"\\)", s)[0], "-", "_")
        statement = local.rendered["stmt/${id}/${i}"]
      }
    ]
  }

  # Statement names across all selected artifacts, for the uniqueness and pattern checks.
  statement_names = flatten([
    for id, list in local.raw_statements : [
      for s in list : replace(try(regex("@id\\(\"([^\"]+)\"\\)", s)[0], ""), "-", "_")
    ]
  ])

  unresolved = {
    for id, t in local.tokens : id => setsubtract(t, setintersection(local.artifact_params[id], toset(keys(var.params))))
  }
  catalog_mismatch = {
    for id, t in local.tokens : id => setsubtract(setunion(t, local.artifact_params[id]), setintersection(t, local.artifact_params[id]))
  }
}
