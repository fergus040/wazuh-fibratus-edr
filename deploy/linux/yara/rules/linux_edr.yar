rule EICAR_Test_File
{
    meta:
        description = "Standard EICAR antivirus test string for YARA verification"
        severity = "high"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule Linux_Fileless_Memfd_Loader
{
    meta:
        description = "Detects Linux ELF or script referencing memfd_create + fexecve/execveat"
        mitre = "T1620"
        severity = "critical"
    strings:
        $s1 = "memfd_create" ascii
        $s2 = "fexecve" ascii
        $s3 = "execveat" ascii
        $s4 = "/proc/self/fd/" ascii
    condition:
        $s1 and ($s2 or $s3 or $s4)
}

rule Linux_ELF_Reverse_Shell_Strings
{
    meta:
        description = "Detects common Linux reverse shell indicators"
        mitre = "T1059.004"
        severity = "critical"
    strings:
        $sh = "/bin/sh" ascii
        $bash = "/bin/bash" ascii
        $devtcp = "/dev/tcp/" ascii
        $dup2 = "dup2" ascii
    condition:
        $devtcp or (($sh or $bash) and $dup2)
}
