
rule Obfuscation {
    strings:
        $eval = "eval(" ascii
        $unescape = "unescape(" ascii
        $fromcharcode = "fromCharCode" ascii
        $charcode = "charCodeAt" ascii
    condition:
        2 of them
}
