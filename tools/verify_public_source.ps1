[CmdletBinding()]
param(
    [string]$Root
)

$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($Root)) {
    $Root = Join-Path -Path $PSScriptRoot -ChildPath '..'
}
$Root = (Resolve-Path -LiteralPath $Root).Path

$forbiddenNames = @(
    'server.properties',
    'keystore.properties',
    'local.properties',
    'google-services.json'
)
$forbiddenExtensions = @('.jks', '.keystore', '.p12', '.pem', '.key', '.apk', '.aab')
$forbiddenDirectories = @('.gradle', '.kotlin', '.cxx', '.externalNativeBuild', 'target', 'out', 'build', '.codex_fixture', '.codex_transaction')

$allFiles = Get-ChildItem -LiteralPath $Root -Recurse -Force -File
$allDirectories = Get-ChildItem -LiteralPath $Root -Recurse -Force -Directory
$badFiles = $allFiles | Where-Object {
    $_.Name -in $forbiddenNames -or $_.Extension.ToLowerInvariant() -in $forbiddenExtensions
}
$badDirectories = $allDirectories | Where-Object { $_.Name -in $forbiddenDirectories }

$textExtensions = @('.kt', '.java', '.gradle', '.properties', '.xml', '.json', '.md', '.txt', '.sh', '.ps1', '.toml', '.rs', '.c', '.h', '.yml', '.yaml')
$textFiles = $allFiles | Where-Object { $_.Extension.ToLowerInvariant() -in $textExtensions }
$privateMaterialHits = $textFiles | Select-String -Pattern @(
    '-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----',
    '^\s*(storePassword|keyPassword)\s*=\s*\S+'
)
$privateIdentifierHits = $textFiles | Select-String -Pattern @(
    'yhyun\.asia',
    'moduleId\s*=\s*yhtq'
)

# 月虹自写服务器协议/验证/加固层标识；公开源码不得残留。
# 上游 third_party 的 ProfileSource.RomV2 / resolveRomV2OtaUrl 属公开引擎路由，不在此列。
# 排除本校验脚本自身，避免黑名单字符串自命中。
$privateBuildLayerHits = $textFiles | Where-Object { $_.Name -ne 'verify_public_source.ps1' } | Select-String -Pattern @(
    'ClientIdentity',
    'ClientSecurity',
    'CompatibilityApi',
    'PrivilegeRecommendation',
    'PrivilegeSuccess',
    'RomV2OtaResolver',
    'GhostLockOtaProvider',
    'OfficialAppSignature',
    'DeviceRequestProof',
    'ApkIntegrity',
    'ApkBuildProof',
    'yh_integrity',
    'buildAttestation',
    'release_apk_bundle',
    'payload\.manifest',
    'TRUSTED_ISSUER',
    'attest_salt',
    'SERVER_PROTOCOL_V2',
    'ROM_PROTOCOL_V2',
    'SERVER_COMPATIBILITY_ENDPOINT',
    'SERVER_MODULE_ID'
)

$startupGateCodeHits = @()
foreach ($codeRootName in @('assistant', 'manager', 'server')) {
    $codeRoot = Join-Path $Root $codeRootName
    if (Test-Path -LiteralPath $codeRoot -PathType Container) {
        $codeFiles = Get-ChildItem -LiteralPath $codeRoot -Recurse -Force -File | Where-Object {
            $_.Extension.ToLowerInvariant() -in @('.kt', '.java', '.gradle', '.xml', '.properties')
        }
        $startupGateCodeHits += $codeFiles | Select-String -Pattern @(
            'StartupVerificationApi',
            'HttpStartupVerificationApi',
            'AnnouncementGate',
            'ChannelVerificationScreen',
            'SERVER_CHANNEL_ENDPOINT',
            'SERVER_CHANNEL_JOIN_URL',
            'SERVER_UPDATE_URL',
            'channelEndpoint\s*=',
            'channelJoinUrl\s*=',
            'updateUrl\s*='
        )
    }
}
$requiredLicenseFiles = @(
    'LICENSE',
    'LICENSES\MPL-2.0.txt',
    'LICENSES\Apache-2.0.txt',
    'LICENSES\GhostLock-Apache-2.0.txt',
    'LICENSES\GPL-2.0.txt',
    'NOTICE.md'
)
$missingLicenses = $requiredLicenseFiles | Where-Object {
    -not (Test-Path -LiteralPath (Join-Path $Root $_) -PathType Leaf)
}

Write-Output "ROOT=$Root"
Write-Output "FILES_SCANNED=$($allFiles.Count)"
Write-Output "FORBIDDEN_FILES=$($badFiles.Count)"
Write-Output "FORBIDDEN_DIRECTORIES=$($badDirectories.Count)"
Write-Output "PRIVATE_MATERIAL_HITS=$($privateMaterialHits.Count)"
Write-Output "PRIVATE_IDENTIFIER_HITS=$($privateIdentifierHits.Count)"
Write-Output "PRIVATE_BUILD_LAYER_HITS=$($privateBuildLayerHits.Count)"
Write-Output "STARTUP_GATE_CODE_HITS=$($startupGateCodeHits.Count)"
Write-Output "MISSING_LICENSE_FILES=$($missingLicenses.Count)"

if ($badFiles.Count -gt 0 -or
    $badDirectories.Count -gt 0 -or
    $privateMaterialHits.Count -gt 0 -or
    $privateIdentifierHits.Count -gt 0 -or
    $privateBuildLayerHits.Count -gt 0 -or
    $startupGateCodeHits.Count -gt 0 -or
    $missingLicenses.Count -gt 0) {
    Write-Output 'PUBLIC_SOURCE_RESULT=FAIL'
    exit 1
}

Write-Output 'PUBLIC_SOURCE_RESULT=PASS'
