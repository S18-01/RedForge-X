# Runs the API in a container on the same Docker network as the database (fast, no Windows-to-Docker port hop).
#   .\scripts\run_api_docker.ps1            # build and start on http://127.0.0.1:8060
param([int]$Port = 8060, [string]$Db = "redforge-postgres")

$pw  = (Select-String -Path .env -Pattern '^POSTGRES_PASSWORD=').Line.Split('=',2)[1].Trim()
$net = (docker inspect $Db --format '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{end}}')
docker build -t redforge-api .
docker rm -f redforge-api 2>$null | Out-Null
docker run -d --name redforge-api --network $net -p "127.0.0.1:${Port}:8000" `
    -e POSTGRES_PASSWORD=$pw -e REDFORGE_DB_HOST=$Db -e REDFORGE_DB_PORT=5432 redforge-api
Write-Host "API starting on http://127.0.0.1:$Port  (logs: docker logs -f redforge-api)"
