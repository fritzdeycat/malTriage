rule UPX_Packed {
    meta:
        description = "Detects UPX packer"
        author = "MalTriage"
        severity = "MEDIUM"
        reference = "T1027.002"
    strings:
        $u0 = "UPX0"
        $u1 = "UPX1"
        $u2 = "UPX!"
    condition:
        2 of them
}

rule MPRESS_Packed {
    meta:
        description = "Detects MPRESS packer"
        author = "MalTriage"
        severity = "MEDIUM"
        reference = "T1027.002"
    strings:
        $m1 = ".MPRESS1"
        $m2 = ".MPRESS2"
    condition:
        any of them
}

rule Themida_Protected {
    meta:
        description = "Detects Themida protection"
        author = "MalTriage"
        severity = "HIGH"
        reference = "T1027"
    strings:
        $t1 = ".themida"
        $t2 = "Themida" nocase
    condition:
        any of them
}

rule ASPack_Packed {
    meta:
        description = "Detects ASPack packer"
        author = "MalTriage"
        severity = "MEDIUM"
        reference = "T1027.002"
    strings:
        $a1 = ".aspack"
        $a2 = ".adata"
    condition:
        any of them
}

rule ConfuserEx_Obfuscated {
    meta:
        description = "Detects ConfuserEx .NET obfuscator"
        author = "MalTriage"
        severity = "HIGH"
        reference = "T1027"
    strings:
        $s1 = "ConfuserEx" nocase
        $s2 = "Confuser.Core" nocase
    condition:
        any of them
}
