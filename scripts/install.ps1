param(
    [Parameter(Mandatory = $true)][string]$Repository,
    [Parameter(Mandatory = $true)][string]$Ref
)

$ErrorActionPreference = 'Stop'
if (-not (Get-Command cargo -CommandType Application -ErrorAction SilentlyContinue)) {
    throw 'Install Rust and Cargo from https://rustup.rs/ first.'
}

$destination = if ($env:CRT_SH_INSTALL_DIR) {
    $env:CRT_SH_INSTALL_DIR
} else {
    Join-Path $env:LOCALAPPDATA 'Programs\crt.sh'
}
$work = Join-Path ([System.IO.Path]::GetTempPath()) ("crt-sh-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $work | Out-Null
try {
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

    & cargo build --locked --release --manifest-path $manifests[0].FullName --target-dir $target
    if ($LASTEXITCODE -ne 0) {
        throw "Cargo build failed with exit code $LASTEXITCODE."
    }

    New-Item -ItemType Directory -Force -Path $destination | Out-Null
    $executable = Join-Path $destination 'crt.sh.exe'
    Copy-Item -LiteralPath (Join-Path $target 'release\crt-sh-rust.exe') -Destination $executable -Force
    Write-Output "Installed $executable"
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force
}
