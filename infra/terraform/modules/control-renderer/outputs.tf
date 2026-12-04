# Every output carries the same preconditions, so a caller cannot read a rendered value from a
# catalog or template that failed a check.

output "files" {
  description = "Rendered file content by artifact id."
  value       = local.files

  precondition {
    condition     = length(local.missing) == 0
    error_message = "Unknown catalog artifact ids: ${join(", ", local.missing)}."
  }
  precondition {
    condition     = length(setsubtract(toset(keys(var.params)), toset(local.declared))) == 0
    error_message = "Parameters not declared in catalog.yaml: ${join(", ", setsubtract(toset(keys(var.params)), toset(local.declared)))}."
  }
  precondition {
    condition     = alltrue([for v in values(var.params) : can(regex("^[A-Za-z0-9:/_.,*@+=-]+$", v))])
    error_message = "A parameter value is empty or contains characters outside [A-Za-z0-9:/_.,*@+=-]."
  }
  precondition {
    condition     = alltrue([for id, m in local.malformed : length(m) == 0])
    error_message = "Malformed <<token>> sequences: ${jsonencode({ for id, m in local.malformed : id => m if length(m) > 0 })}."
  }
  precondition {
    condition     = alltrue([for id, u in local.unresolved : length(u) == 0])
    error_message = "Unresolved tokens: ${jsonencode({ for id, u in local.unresolved : id => u if length(u) > 0 })}."
  }
  precondition {
    condition     = alltrue([for id, d in local.catalog_mismatch : length(d) == 0])
    error_message = "catalog.yaml params differ from the tokens each file uses: ${jsonencode({ for id, d in local.catalog_mismatch : id => d if length(d) > 0 })}."
  }
}

output "statements" {
  description = "Policy artifacts split into statements: artifact id => list of {id, name, statement}. `name` is the @id with hyphens replaced by underscores (AgentCore policy names match [A-Za-z][A-Za-z0-9_]{0,47})."
  value       = local.statements

  precondition {
    condition     = length(local.missing) == 0 && alltrue([for id, u in local.unresolved : length(u) == 0])
    error_message = "Rendering failed; see the `files` output checks."
  }
  precondition {
    condition     = alltrue([for n in local.statement_names : can(regex("^[A-Za-z][A-Za-z0-9_]{0,47}$", n))])
    error_message = "Every policy statement needs @id(\"...\") that maps to a valid AgentCore policy name ([A-Za-z][A-Za-z0-9_]*, at most 48 characters): ${jsonencode(local.statement_names)}."
  }
  precondition {
    condition     = length(local.statement_names) == length(distinct(local.statement_names))
    error_message = "Policy statement names must be unique across the rendered artifacts."
  }
}

output "statement_names" {
  description = "Policy statement names by artifact id, from the raw text, so they are known at plan time and usable as for_each keys."
  value = {
    for id, list in local.raw_statements : id => [
      for s in list : replace(try(regex("@id\\(\"([^\"]+)\"\\)", s)[0], ""), "-", "_")
    ]
  }
}

output "artifacts" {
  description = "Catalog metadata of the rendered artifacts: id => {file, kind, api_target, validation_mode, owasp}."
  value = {
    for id, a in local.selected : id => {
      file            = a.file
      kind            = a.kind
      api_target      = a.api_target
      validation_mode = try(a.validation_mode, null)
      owasp           = try(a.owasp, [])
    }
  }
}
