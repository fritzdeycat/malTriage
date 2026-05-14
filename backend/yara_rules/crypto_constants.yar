rule AES_Constants {
    meta:
        description = "Detects AES S-box constants"
        author = "MalTriage"
        severity = "LOW"
        reference = "T1573"
    strings:
        $sbox = { 63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76 }
    condition:
        $sbox
}

rule ChaCha20_Constants {
    meta:
        description = "Detects ChaCha20/Salsa20 magic constants"
        author = "MalTriage"
        severity = "LOW"
        reference = "T1573"
    strings:
        $c1 = "expand 32-byte k"
        $c2 = "expand 16-byte k"
    condition:
        any of them
}

rule BCrypt_API_Usage {
    meta:
        description = "Uses Windows BCrypt APIs for encryption"
        author = "MalTriage"
        severity = "LOW"
        reference = "T1027"
    strings:
        $b1 = "BCryptOpenAlgorithmProvider" nocase
        $b2 = "BCryptGenerateSymmetricKey" nocase
        $b3 = "BCryptEncrypt" nocase
    condition:
        2 of them
}
