# 本地验证：与 .github/workflows/ci.yml 的口径保持一致。
#
#   pwsh scripts\verify.ps1
#   pwsh scripts\verify.ps1 -SkipTests
#   pwsh scripts\verify.ps1 -SkipRelease
#
# 任何一步失败都会立即退出并返回非零。

param(
    [switch]$SkipTests,
    [switch]$SkipRelease
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
Push-Location $repo
try {
    function Invoke-Step([string]$name, [scriptblock]$action) {
        Write-Host "==> $name" -ForegroundColor Cyan
        & $action
        if ($LASTEXITCODE -ne 0) {
            Write-Host "FAILED: $name (exit $LASTEXITCODE)" -ForegroundColor Red
            exit $LASTEXITCODE
        }
    }

    Invoke-Step 'cargo fmt --check' { cargo fmt --all -- --check }
    Invoke-Step 'clippy (debug)' { cargo clippy --workspace --all-targets -- -D warnings }
    # 锁文件必须与清单一致：二进制项目里锁文件漂移会解析出不同的依赖树。
    Invoke-Step 'check (locked)' { cargo check --workspace --locked }

    if (-not $SkipRelease) {
        # release 关闭 debug_assertions：能抓到只靠 debug 才存在的代码
        Invoke-Step 'clippy (release)' {
            cargo clippy --workspace --release --all-targets -- -D warnings
        }
        Invoke-Step 'check (release)' { cargo check --workspace --release --all-targets }
    }

    if (-not $SkipTests) {
        # 集成测试单独列出来：--test 过滤让失败时能一眼看出是哪一类契约破了。
        # cfg(unix) 的用例（unix_socket / notify_e2e / cli_get）在 Windows 上会自动跳过。
        Invoke-Step 'test (workspace)' { cargo test --workspace -- --test-threads=1 }
        foreach ($suite in @('backend_contract', 'unix_socket', 'notify_e2e', 'cli_get')) {
            Invoke-Step "test ($suite)" {
                cargo test -p rbw-broker --test $suite -- --test-threads=1
            }
        }
    }

    Write-Host 'OK: 全部检查通过' -ForegroundColor Green
}
finally {
    Pop-Location
}
