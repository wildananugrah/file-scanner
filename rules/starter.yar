/*
  Starter rules. They cover a few common cases only: add your own and trusted
  third-party rule files to this folder. meta.verdict = "block" (default) or "review".
*/
rule EICAR_Test_File {
  meta:
    description = "EICAR antivirus test file"
  strings:
    $a = "$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
  condition:
    $a
}

rule PHP_Webshell_Code {
  meta:
    description = "PHP code that runs request input"
  strings:
    $php = "<?php" nocase
    $run = /(eval|assert|system|passthru|shell_exec|exec|popen|proc_open)\s*\(\s*(base64_decode\s*\(\s*)?(\$_(GET|POST|REQUEST|COOKIE|SERVER)|file_get_contents\s*\(\s*['"]php:\/\/input)/ nocase
  condition:
    $php and $run
}

rule PHP_Tag_In_Upload {
  meta:
    description = "PHP open tag inside a document or image"
    verdict = "review"
  strings:
    $php = /<\?php\s/ nocase
  condition:
    $php
}

rule JSP_Webshell_Code {
  meta:
    description = "JSP code that runs commands"
  strings:
    $tag = "<%"
    $a = "Runtime.getRuntime().exec(" nocase
    $b = "new ProcessBuilder(" nocase
  condition:
    $tag and any of ($a, $b)
}

rule Embedded_Windows_Executable {
  meta:
    description = "Windows executable inside the file"
  strings:
    $dos = "This program cannot be run in DOS mode"
    $dos2 = "This program must be run under Win32"
  condition:
    any of them
}

rule Office_Equation_Editor_Object {
  meta:
    description = "Equation Editor object, commonly exploited (CVE-2017-11882)"
  strings:
    $clsid = { 02 CE 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
    $name = "Equation.3" ascii wide
  condition:
    any of them
}

rule PowerShell_Download_Cradle {
  meta:
    description = "PowerShell command that downloads or hides code"
  strings:
    $ps = "powershell" ascii wide nocase
    $a = "DownloadString(" ascii wide nocase
    $b = "DownloadFile(" ascii wide nocase
    $c = /-e(nc|ncodedcommand)?\s+[A-Za-z0-9+\/=]{40,}/ ascii wide nocase
    $d = "Invoke-WebRequest" ascii wide nocase
  condition:
    $ps and any of ($a, $b, $c, $d)
}
