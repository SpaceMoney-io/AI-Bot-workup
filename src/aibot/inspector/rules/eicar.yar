rule eicar_test_file {
  meta:
    severity = "danger"
  strings:
    $a = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
  condition:
    $a
}
