@{
    Severity     = @('Error', 'Warning')
    IncludeRules = @('PSUseCompatibleSyntax', 'PSUseCompatibleCmdlets', 'PSAvoidUsingCmdletAliases',
                     'PSAvoidUsingWriteHost', 'PSUseApprovedVerbs', 'PSAvoidUsingPlainTextForPassword',
                     'PSUseShouldProcessForStateChangingFunctions', 'PSUseBOMForUnicodeEncodedFile')
    Rules        = @{
        PSUseCompatibleSyntax = @{ Enable = $true; TargetVersions = @('5.1') }
    }
}