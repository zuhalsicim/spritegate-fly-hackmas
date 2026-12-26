# 1-Command Windows PowerShell Deployment to a Real Fly.io Sprite
param(
    [string]$SpriteName = "spritegate-hackmas"
)

$ErrorActionPreference = "Stop"

if (-not (Get-Command fly -ErrorAction SilentlyContinue)) {
    Write-Host "Installing Fly.io CLI (flyctl)..."
    iwr https://fly.io/install.ps1 -useb | iex
}

Write-Host "1. Creating hardware-isolated Fly.io Sprite '$SpriteName'..."
fly sprites create --skip-console $SpriteName

Write-Host "2. Checking connected Sprites 2 Connectors (Box, GitHub, OpenRouter)..."
fly sprites connectors list -s $SpriteName

Write-Host "3. Uploading SpriteGate zero-trust verifier files into Sprite..."
fly sprites exec -s $SpriteName -- mkdir -p /home/sprite/spritegate
foreach ($f in @("sprites_connector.py", "invaria_sandbox_engine.py", "mock_sprite_gateway.py", "server.py", "test_spritegate.py")) {
    Get-Content -Raw $f | fly sprites exec -s $SpriteName -- tee "/home/sprite/spritegate/$f" > $null
}

Write-Host "4. Running SpriteGate self-test inside the isolated Linux Sprite microVM..."
fly sprites exec -s $SpriteName -- python3 -m unittest -v /home/sprite/spritegate/test_spritegate.py

Write-Host "5. Launching SpriteGate Web UI on port 8080 inside '$SpriteName'..."
Write-Host "   (Use ?theme=sweater for the 1998 Ugly Holiday Sweater UI!)"
fly sprites exec -s $SpriteName -- python3 /home/sprite/spritegate/server.py --port 8080
