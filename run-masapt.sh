#!/bin/bash

# Full MASAPT Docker setup + run script

TARGET=${1:-"http://testphp.vulnweb.com"}

echo "=== Step 1: Clean start ==="
docker-compose down -v --remove-orphans 2>/dev/null
docker rm -f masapt-xmpp masapt-agent 2>/dev/null

echo "=== Step 2: Build and start containers ==="
docker-compose up -d --build

echo "=== Step 3: Wait for ejabberd healthy ==="
until docker inspect --format='{{.State.Health.Status}}' masapt-xmpp 2>/dev/null | grep -q "healthy"; do
    sleep 5
    echo "  waiting..."
done
echo "  ejabberd is ready!"

echo "=== Step 4: Configure ejabberd timeouts ==="
# docker cp works on WSL — no file mount issues
docker cp ejabberd.yml masapt-xmpp:/home/ejabberd/conf/ejabberd.yml
docker exec masapt-xmpp ejabberdctl reload_config
echo "  ejabberd configured for long-running operations"

echo "=== Step 5: Register XMPP users ==="
docker exec masapt-xmpp ejabberdctl register explorer localhost explorerSecret
docker exec masapt-xmpp ejabberdctl register coordinator localhost coordinatorSecret
docker exec masapt-xmpp ejabberdctl register sqlinjector localhost injectorSecret
docker exec masapt-xmpp ejabberdctl register reporter localhost reporterSecret

echo "=== Step 6: Run MASAPT ==="
echo "  Target: $TARGET"
echo "  (sqlmap will take 5-15 minutes, be patient)"
echo ""
docker exec -it masapt-agent ./masapt-docker -t "$TARGET"