rule Process_Injection_APIs
{
    meta:
        description = "Combination of APIs commonly used for process injection"
        severity = "high"
        category = "imports"
        author = "DEXMOND MIE"
    strings:
        $a1 = "VirtualAllocEx" ascii
        $a2 = "WriteProcessMemory" ascii
        $a3 = "CreateRemoteThread" ascii
        $a4 = "NtCreateThreadEx" ascii
        $a5 = "QueueUserAPC" ascii
    condition:
        uint16(0) == 0x5A4D and 3 of them
}

rule PowerShell_Encoded_Command
{
    meta:
        description = "PowerShell with encoded/hidden command indicators"
        severity = "high"
        author = "DEXMOND MIE"
    strings:
        // One-letter character classes prevent this rule file from self-matching;
        // matched byte sequences are identical (verified by engine/tests/rules_equality_d2.py).
        $ps1 = /powershel[l]/ ascii wide nocase
        $ps2 = /pws[h]/ ascii wide nocase
        $enc1 = /-encodedcomman[d]/ ascii wide nocase
        $enc2 = /-en[c] / ascii wide nocase
        $enc3 = /\/en[c] / ascii wide nocase
        $hidden1 = /-windowstyle hidde[n]/ ascii wide nocase
        $hidden2 = /-w hidde[n]/ ascii wide nocase
        $bypass1 = /-executionpolicy bypas[s]/ ascii wide nocase
        $bypass2 = /-ep bypas[s]/ ascii wide nocase
    condition:
        any of ($ps*) and any of ($enc*, $hidden*, $bypass*)
}

rule Ransomware_Note_Indicators
{
    meta:
        description = "Strings typical of ransomware ransom notes"
        severity = "high"
        author = "DEXMOND MIE"
    strings:
        // Written so that this file never holds a phrase in one piece (a one-letter class is the
        // letter itself): MIE's own rule file does not match this rule. The same matches as the fix
        // branch's literal strings (engine/tests/rules_equality_d2.py).
        $r1 = /your files have been encr[y]pted/ ascii wide nocase
        $r2 = /decr[y]pt your files/ ascii wide nocase
        $r3 = /bitc[o]in/ ascii wide nocase
        $r4 = /pay the rans[o]m/ ascii wide nocase
        $r5 = /rest[o]re your files/ ascii wide nocase
    condition:
        filesize < 64KB and uint16(0) != 0x5A4D and ($r1 or $r2 or $r4) and 2 of them
}

rule AntiDebug_AntiVM_Strings
{
    meta:
        description = "Anti-debugging / anti-VM technique indicators"
        severity = "medium"
        category = "imports"
        author = "DEXMOND MIE"
    strings:
        $d1 = "IsDebuggerPresent" ascii
        $d2 = "CheckRemoteDebuggerPresent" ascii
        $v1 = "VBoxService" ascii nocase
        $v2 = "vmtoolsd" ascii nocase
        $v3 = "SbieDll.dll" ascii
    condition:
        uint16(0) == 0x5A4D and 2 of them
}
