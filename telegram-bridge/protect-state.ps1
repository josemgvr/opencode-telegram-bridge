param([Parameter(Mandatory=$true)][string]$StatePath, [switch]$Create)
$ErrorActionPreference = 'Stop'
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
$system = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')
if ($Create) {
    if (Test-Path -LiteralPath $StatePath) { throw 'El directorio ya existe; no se modificará.' }
    $null = New-Item -ItemType Directory -Path $StatePath
    $acl = Get-Acl -LiteralPath $StatePath
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($rule in @($acl.Access)) { $acl.RemoveAccessRuleSpecific($rule) }
    foreach ($who in @($sid,$system)) {
        $rule = [System.Security.AccessControl.FileSystemAccessRule]::new($who,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
        $acl.AddAccessRule($rule)
    }
    $acl.SetOwner($sid)
    Set-Acl -LiteralPath $StatePath -AclObject $acl
}
$item = Get-Item -Force -LiteralPath $StatePath
if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Directorio de estado inválido.' }
# Refuse reparse points and unexpected ACL grants, including children. Do not repair implicitly.
$items = @($item) + @(Get-ChildItem -LiteralPath $StatePath -Force)
foreach ($entry in $items) {
    if (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -or ($entry.PSIsContainer -and $entry.FullName -ne $item.FullName)) { throw 'Entrada de estado inesperada.' }
    $a = Get-Acl -LiteralPath $entry.FullName
    if ($entry.FullName -eq $item.FullName -and !$a.AreAccessRulesProtected) { throw 'Herencia de ACL activa.' }
    if ($a.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne $sid.Value) { throw 'Propietario inesperado.' }
    foreach ($rule in $a.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin @($sid.Value,$system.Value)) { throw 'ACL demasiado amplia.' }
    }
}
