param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$VmArgs
)
$ErrorActionPreference = 'Stop'
$python = Get-Command python -ErrorAction Stop
& $python.Source (Join-Path $PSScriptRoot 'run_vm.py') @VmArgs
exit $LASTEXITCODE
