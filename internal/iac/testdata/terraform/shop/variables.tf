variable "env" {
  type    = string
  default = "prod"
}

variable "db_cidr" {
  type    = string
  default = "10.0.0.0/16"
}

variable "encrypt_volumes" {
  type    = bool
  default = true
}

variable "extra_ports" {
  type    = list(number)
  default = []
}
