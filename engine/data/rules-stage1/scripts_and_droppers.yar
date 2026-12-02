rule JS_Obfuscated_Dropper
{
    meta:
        description = "Obfuscated JavaScript dropper patterns"
        severity = "high"
        author = "DEXMOND MIE"
    strings:
        // One-letter character classes prevent this rule file from self-matching;
        // matched byte sequences are identical (verified by engine/tests/rules_equality_d2.py).
        $a = /eva[l]\(/ ascii
        $b = /unescap[e]\(/ ascii
        $c = /fromCharCod[e]/ ascii
        $d = /ActiveXObjec[t]/ ascii
        $e = /WScript\.Shel[l]/ ascii
    condition:
        3 of them
}

rule VBS_Macro_Downloader
{
    meta:
        description = "VBScript / macro downloader indicators"
        severity = "high"
        author = "DEXMOND MIE"
    strings:
        $a = /CreateObjec[t]/ ascii nocase
        $b = /MSXML2\.XMLHTT[P]/ ascii nocase
        $c = /ADODB\.Strea[m]/ ascii nocase
        $d = /Shell\.Applicatio[n]/ ascii nocase
        $e = /WinHttp\.WinHttpReques[t]/ ascii nocase
    condition:
        2 of them
}

rule Office_Macro_AutoExec
{
    meta:
        description = "Office macro auto-execution entry points"
        severity = "medium"
        author = "DEXMOND MIE"
    strings:
        $a = /AutoOpe[n]/ ascii
        $b = /Document_Ope[n]/ ascii
        $c = /Workbook_Ope[n]/ ascii
        $d = /Auto_Clos[e]/ ascii
        $e = /Shel[l]\(/ ascii
    condition:
        2 of them
}

rule Suspicious_Batch_Commands
{
    meta:
        description = "Batch/CMD abuse indicators"
        severity = "medium"
        author = "DEXMOND MIE"
    strings:
        $a = /vssadmin delete shadow[s]/ ascii nocase
        $b = /bcdedit \/se[t]/ ascii nocase
        $c = /wbadmin delete catalo[g]/ ascii nocase
        $d = /netsh firewal[l]/ ascii nocase
        $e = /reg ad[d]/ ascii nocase
        $f = /schtasks \/creat[e]/ ascii nocase
    condition:
        2 of them
}
