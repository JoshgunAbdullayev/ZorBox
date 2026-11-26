
rule RegistryManipulation {
    strings:
        $reg1 = "RegSetValue" ascii
        $reg2 = "reg add" ascii
        $reg3 = "Registry" ascii
    condition:
        2 of them
}
