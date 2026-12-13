#Requires -Version 7.4
[CmdletBinding()]
param([string]$RequestPath = (Join-Path $PSScriptRoot 'release-request.json'),
      [string]$PublicKeyPath = (Join-Path $PSScriptRoot 'MeaUpdatePublicKey.pem'),
      [string]$Destination = (Join-Path $PSScriptRoot 'payload'),
      [switch]$ValidateOnly, [switch]$VerifyOnly)

function Read-PublicReleaseRequest([string]$Path) {
    if((Get-Item -LiteralPath $Path).Length -gt 131072){throw 'Release request exceeds its size limit.'}
    $request=Get-Content -LiteralPath $Path -Raw|ConvertFrom-Json
    if($request.schema -isnot [long] -and $request.schema -isnot [int]){throw 'Invalid release schema type.'}
    if($request.schema-ne 1 -or $request.version -isnot [string] -or $request.version -cnotmatch '\A(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\z' -or
       @($request.version.Split('.')|Where-Object{[int]$_-gt 65534}).Count){throw 'Invalid release version/schema.'}
    $now=[DateTimeOffset]::UtcNow
    $created=[DateTimeOffset]::Parse($request.createdAt)
    $expires=[DateTimeOffset]::Parse($request.expiresAt)
    if($created-gt $now.AddMinutes(5) -or $expires-le $now -or $expires-le $created -or $expires-$created-gt [TimeSpan]::FromHours(1)){throw 'Release handoff expired or has invalid timestamps.'}
    if($request.notes -isnot [string] -or $request.notes.Length-gt 24000){throw 'Invalid release notes.'}
    $names=@('MeaCompanion.exe','MeaCompanion-win-x64.zip','MeaCompanion-win-x64-update.zip','MeaCompanion-update.json','MeaCompanion-update.sig')
    if(@($request.assets).Count-ne $names.Count){throw 'Exactly five release assets are required.'}
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($asset in $request.assets){
        if($asset.name -cnotin $names -or -not $seen.Add($asset.name)){throw 'Unexpected or duplicate release asset.'}
        if($asset.size -isnot [long] -and $asset.size -isnot [int]){throw 'Invalid asset size.'}
        $maximum=if($asset.name-eq 'MeaCompanion-update.sig'){8192}elseif($asset.name-eq 'MeaCompanion-update.json'){1048576}else{536870912}
        if($asset.size-le 0 -or $asset.size-gt $maximum -or $asset.sha256-cnotmatch '\A[a-fA-F0-9]{64}\z'){throw 'Invalid release size/digest.'}
        Assert-PublicDownloadUri ([Uri]$asset.url)
    }
    return $request
}

function Assert-PublicDownloadUri([Uri]$Uri) {
    if(-not $Uri.IsAbsoluteUri -or $Uri.Scheme-ne 'https' -or -not $Uri.IsDefaultPort -or $Uri.UserInfo.Length -or $Uri.Fragment.Length -or
       $Uri.IdnHost -notin @('release-assets.githubusercontent.com','objects.githubusercontent.com')){throw 'Untrusted release download host.'}
}

function Save-PublicReleaseAsset($Asset,[string]$Path) {
    $handler=[Net.Http.HttpClientHandler]::new();$handler.AllowAutoRedirect=$false;$handler.UseCookies=$false
    $http=[Net.Http.HttpClient]::new($handler);$http.Timeout=[TimeSpan]::FromMinutes(15)
    try {
        $uri=[Uri]$Asset.url
        for($redirect=0;$redirect-lt 5;$redirect++){
            Assert-PublicDownloadUri $uri
            $response=$http.GetAsync($uri,[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
            if([int]$response.StatusCode -in @(301,302,303,307,308)){
                $location=$response.Headers.Location
                if($null-eq $location){$response.Dispose();throw 'Missing release redirect.'}
                $uri=[Uri]::new($uri,$location);$response.Dispose();continue
            }
            try {
                if(-not $response.IsSuccessStatusCode){throw "Release download failed with HTTP $([int]$response.StatusCode). Refresh the private handoff."}
                $length=$response.Content.Headers.ContentLength
                if($null-ne $length -and $length-ne $Asset.size){throw 'Release download has an unexpected length.'}
                $sourceStream=$response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
                $output=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
                try {
                    $buffer=[byte[]]::new(131072);$total=0L
                    while(($count=$sourceStream.Read($buffer,0,$buffer.Length))-gt 0){$total+=$count;if($total-gt $Asset.size){throw 'Release download exceeded the declared size.'};$output.Write($buffer,0,$count)}
                    if($total-ne $Asset.size){throw 'Incomplete release download.'}
                }finally{$output.Dispose();$sourceStream.Dispose()}
            }finally{$response.Dispose()}
            if((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash-cne $Asset.sha256.ToUpperInvariant()){throw 'Release asset hash mismatch.'}
            return
        }
        throw 'Too many release redirects.'
    }finally{$http.Dispose()}
}

function Test-PublicReleasePackage($Request,[string]$Folder,[string]$KeyPath) {
    foreach($asset in $Request.assets){
        $path=Join-Path $Folder $asset.name
        if((Get-Item -LiteralPath $path).Length-ne $asset.size -or (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash-cne $asset.sha256.ToUpperInvariant()){throw 'Release asset does not match the handoff.'}
    }
    $json=[IO.File]::ReadAllBytes((Join-Path $Folder 'MeaCompanion-update.json'))
    $signature=[IO.File]::ReadAllBytes((Join-Path $Folder 'MeaCompanion-update.sig'))
    $rsa=[Security.Cryptography.RSA]::Create()
    try {
        $rsa.ImportFromPem([IO.File]::ReadAllText($KeyPath))
        if(-not $rsa.VerifyData($json,$signature,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pss)){throw 'Invalid update signature.'}
    }finally{$rsa.Dispose()}
    $manifest=[Text.Encoding]::UTF8.GetString($json)|ConvertFrom-Json
    if($manifest.product-cne 'MeaCompanion' -or $manifest.schema-ne 1 -or $manifest.platform-cne 'win-x64' -or $manifest.version-cne $Request.version){throw 'Signed release identity does not match the handoff.'}
    $archive=Get-Item -LiteralPath (Join-Path $Folder 'MeaCompanion-win-x64-update.zip')
    if($archive.Length-ne $manifest.archive.size -or (Get-FileHash -LiteralPath $archive.FullName -Algorithm SHA256).Hash-cne $manifest.archive.sha256.ToUpperInvariant()){throw 'Update archive does not match its signed manifest.'}
    return $manifest
}

function Find-GitHubRelease([string]$Repository,[string]$Tag,[hashtable]$Headers) {
    # The tag endpoint excludes drafts. Authenticated listing includes them.
    for($page=1;$page-le 100;$page++){
        $batch=Invoke-RestMethod -Uri "https://api.github.com/repos/$Repository/releases?per_page=100&page=$page" -Headers $Headers -TimeoutSec 60
        $candidates=@($batch|Where-Object tag_name -CEQ $Tag)
        if($candidates.Count-gt 1){throw 'Ambiguous release tag.'}
        if($candidates.Count-eq 1){return $candidates[0]}
        if(@($batch).Count-lt 100){return $null}
    }
    throw 'Release lookup exceeded its pagination limit.'
}

function Assert-PublicReleaseOrder([string]$Repository,[string]$Version,[hashtable]$Headers) {
    $latest=Invoke-WebRequest -Uri "https://api.github.com/repos/$Repository/releases/latest" -Headers $Headers -SkipHttpErrorCheck -TimeoutSec 60
    if($latest.StatusCode-eq 404){return}
    if($latest.StatusCode-ne 200){throw 'Cannot inspect the latest stable public version.'}
    $tag=($latest.Content|ConvertFrom-Json).tag_name
    if($tag-cnotmatch '\Av(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\z'){throw 'Invalid latest stable version.'}
    if([version]$tag.Substring(1)-gt [version]$Version){throw 'Refusing to make an older version the latest public release.'}
}

function Publish-PublicRelease($Request,[string]$Folder) {
    $repository='Aleksei-Melnik/MeaCompanion-Releases'
    if($env:GITHUB_REPOSITORY-cne $repository -or -not $env:GH_TOKEN){throw 'Publisher must run in the official public repository.'}
    $tag='v'+$Request.version
    $headers=@{Authorization='Bearer '+$env:GH_TOKEN;Accept='application/vnd.github+json';'User-Agent'='MeaCompanion-public-publisher'}
    $api="https://api.github.com/repos/$repository"
    Assert-PublicReleaseOrder $repository $Request.version $headers
    $existing=Find-GitHubRelease $repository $tag $headers
    $paths=@($Request.assets|ForEach-Object{Join-Path $Folder $_.name})
    $notesPath=Join-Path $Folder 'release-notes.md'
    [IO.File]::WriteAllText($notesPath,$Request.notes,[Text.UTF8Encoding]::new($false))
    if($existing){
        if($existing.prerelease){throw 'Existing release is a prerelease; refusing automatic promotion.'}
        foreach($asset in $existing.assets){
            $expected=@($Request.assets|Where-Object name -CEQ $asset.name)
            if($expected.Count-ne 1 -or $asset.size-ne $expected[0].size -or $asset.digest-cne ('sha256:'+$expected[0].sha256.ToLowerInvariant())){throw 'Existing public release differs; refusing replacement.'}
        }
        if(-not $existing.draft){
            if($existing.assets.Count-ne 5){throw 'Published release is incomplete; refusing automatic replacement.'}
            'Identical public release is already published.';return
        }
        $paths=@($Request.assets|Where-Object{$_.name -cnotin @($existing.assets.name)}|ForEach-Object{Join-Path $Folder $_.name})
        if($paths.Count){& gh release upload $tag @paths --repo $repository;if($LASTEXITCODE-ne 0){throw 'Draft asset upload failed.'}}
    }else{
        & gh release create $tag @paths --repo $repository --target $env:GITHUB_SHA --title "Mea Companion $tag" --notes-file $notesPath --draft
        if($LASTEXITCODE-ne 0){throw 'Public draft creation failed.'}
    }
    $draft=Find-GitHubRelease $repository $tag $headers
    if($null-eq $draft){throw 'Uploaded public draft was not found.'}
    $uploaded=Invoke-RestMethod -Uri "$api/releases/$($draft.id)" -Headers $headers
    if(-not $uploaded.draft -or $uploaded.assets.Count-ne 5){throw 'Public draft does not contain all five files.'}
    foreach($expected in $Request.assets){
        $actual=@($uploaded.assets|Where-Object name -CEQ $expected.name)
        if($actual.Count-ne 1 -or $actual[0].size-ne $expected.size -or $actual[0].digest-cne ('sha256:'+$expected.sha256.ToLowerInvariant()) -or $actual[0].state-ne 'uploaded'){throw 'Remote public draft validation failed.'}
    }
    Assert-PublicReleaseOrder $repository $Request.version $headers
    & gh release edit $tag --repo $repository --draft=false --latest
    if($LASTEXITCODE-ne 0){throw 'Public release publication failed.'}
    'Published verified '+$tag+' to '+$repository
}

if ($MyInvocation.InvocationName -ne '.') {
    $ErrorActionPreference='Stop'
    $request = Read-PublicReleaseRequest $RequestPath
    if ($ValidateOnly) { 'Release request validated.'; return }
    if(-not $VerifyOnly){
        if(Test-Path -LiteralPath $Destination){throw 'Publisher output already exists; use a fresh directory.'}
        [IO.Directory]::CreateDirectory($Destination)|Out-Null
        foreach($asset in $request.assets){Save-PublicReleaseAsset $asset (Join-Path $Destination $asset.name)}
    }
    $manifest=Test-PublicReleasePackage $request $Destination $PublicKeyPath
    "Verified public package $($manifest.version)."
    if(-not $VerifyOnly){Publish-PublicRelease $request $Destination}
}
