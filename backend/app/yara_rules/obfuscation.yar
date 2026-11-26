
rule Obfuscation {
    strings:
        $eval = "eval(" ascii
        $unescape = "unescape(" ascii
        $fromcharcode = "fromCharCode" ascii
    condition:
        2 of them
}
