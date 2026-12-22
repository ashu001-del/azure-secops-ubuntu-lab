variable "subscription_id" {
  type = string
}

variable "location" {
  type    = string
  default = "centralindia"
}

variable "admin_username" {
  type    = string
  default = "azureuser"
}

variable "my_ip_cidr" {
  type = string
}

variable "ssh_public_key" {
  type = string
}
