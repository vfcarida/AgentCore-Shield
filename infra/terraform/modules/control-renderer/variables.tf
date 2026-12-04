variable "control_library_dir" {
  description = "Path to control-library/ (the directory that holds catalog.yaml)."
  type        = string
}

variable "artifact_ids" {
  description = "Catalog artifact ids to render."
  type        = list(string)

  validation {
    condition     = length(var.artifact_ids) > 0 && length(var.artifact_ids) == length(distinct(var.artifact_ids))
    error_message = "artifact_ids must be a non-empty list without duplicates."
  }
}

variable "params" {
  description = "Values for <<param>> tokens. Keys must be declared in catalog.yaml. Values must match [A-Za-z0-9:/_.,*@+=-]+ (the renderer.py rule)."
  type        = map(string)
  default     = {}
}
