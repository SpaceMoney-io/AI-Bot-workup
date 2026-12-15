rule encoded_powershell {
  meta:
    severity = "danger"
  strings:
    $a = "powershell"
    $b = "-enc"
  condition:
    $a and $b
}

rule bash_dev_tcp {
  meta:
    severity = "danger"
  strings:
    $a = "/dev/tcp/"
  condition:
    $a
}
