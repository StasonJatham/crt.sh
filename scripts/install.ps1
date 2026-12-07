param(
    [string]$Repository = 'StasonJatham/crt.sh',
    [string]$Ref = 'main'
)

$ErrorActionPreference = 'Stop'
if (-not (Get-Command cargo -CommandType Application -ErrorAction SilentlyContinue)) {
    throw 'Install Rust and Cargo from https://rustup.rs/ first.'
}

function Add-InstallPath([string]$PathValue, [string]$Directory) {
    $separators = [char[]]@('\', '/')
    foreach ($entry in ($PathValue -split ';')) {
        if ([Environment]::ExpandEnvironmentVariables($entry.Trim('"')).TrimEnd($separators) -eq $Directory.TrimEnd($separators)) {
            return $PathValue
        }
    }
    if ($PathValue) { return "$Directory;$PathValue" }
    return $Directory
}

$destination = if ($env:CRT_SH_INSTALL_DIR) {
    $env:CRT_SH_INSTALL_DIR
} else {
    Join-Path $env:LOCALAPPDATA 'Programs\crt.sh'
}
$work = Join-Path ([System.IO.Path]::GetTempPath()) ("crt-sh-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $work | Out-Null
try {
    if ($env:CRT_SH_SOURCE_DIR) {
        $manifest = Join-Path $env:CRT_SH_SOURCE_DIR 'Cargo.toml'
        $target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $env:CRT_SH_SOURCE_DIR 'target' }
    } else {
        $archive = Join-Path $work 'source.zip'
        $source = Join-Path $work 'source'
        $target = Join-Path $work 'target'
        Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/$Repository/archive/$Ref.zip" -OutFile $archive
        Expand-Archive -LiteralPath $archive -DestinationPath $source
        $manifests = @(Get-ChildItem -LiteralPath $source -Directory | ForEach-Object {
            Get-Item -LiteralPath (Join-Path $_.FullName 'Cargo.toml') -ErrorAction SilentlyContinue
        })
        if ($manifests.Count -ne 1) {
            throw 'The GitHub archive did not contain a single Rust project.'
        }

        $manifest = $manifests[0].FullName
    }
    & cargo build --locked --release --manifest-path $manifest --target-dir $target
    if ($LASTEXITCODE -ne 0) {
        throw "Cargo build failed with exit code $LASTEXITCODE."
    }

    New-Item -ItemType Directory -Force -Path $destination | Out-Null
    $destination = (Resolve-Path -LiteralPath $destination).Path
    $executable = Join-Path $destination 'crt.sh.exe'
    $staged = Join-Path $destination (".crt-sh-" + [guid]::NewGuid())
    try {
        Copy-Item -LiteralPath (Join-Path $target 'release\crt-sh-rust.exe') -Destination $staged
        if ([System.IO.File]::Exists($executable)) {
            [System.IO.File]::Replace($staged, $executable, [NullString]::Value)
        } else {
            [System.IO.File]::Move($staged, $executable)
        }
    } finally {
        if ([System.IO.File]::Exists($staged)) {
            [System.IO.File]::Delete($staged)
        }
    }

    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $updatedPath = Add-InstallPath $userPath $destination
    if ($updatedPath -ne $userPath) {
        [Environment]::SetEnvironmentVariable('Path', $updatedPath, 'User')
    }
    $env:Path = Add-InstallPath $env:Path $destination

    $aliasLine = 'Set-Alias -Name crt.sh -Value crt.sh.exe -Scope Global # crt.sh installer'
    $profilePath = $PROFILE.CurrentUserAllHosts
    if (-not (Test-Path -LiteralPath $profilePath) -or
        -not ((Get-Content -LiteralPath $profilePath) -contains $aliasLine)) {
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $profilePath) | Out-Null
        Add-Content -LiteralPath $profilePath -Value ("{0}{1}" -f [Environment]::NewLine, $aliasLine)
    }
    Set-Alias -Name crt.sh -Value crt.sh.exe -Scope Global
    Write-Output "Installed $executable"
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force
}
