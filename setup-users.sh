#!/bin/bash

echo "Waiting for ejabberd to be fully ready..."
sleep 5

echo "Checking ejabberd configuration..."
docker exec masapt-xmpp ejabberdctl status

echo ""
echo "Creating XMPP users on ejabberd domain..."

docker exec masapt-xmpp ejabberdctl register reporter ejabberd repoterSecret
docker exec masapt-xmpp ejabberdctl register explorer ejabberd explorerSecret
docker exec masapt-xmpp ejabberdctl register coordinator ejabberd coordinatorSecret
docker exec masapt-xmpp ejabberdctl register sqlinjector ejabberd injectorSecret

echo ""
echo "Verifying users were created:"
docker exec masapt-xmpp ejabberdctl registered_users ejabberd

echo ""
echo "✅ Setup complete! You can now run MASAPT with:"
echo "docker exec -it masapt-agent ./masapt-docker -t http://testphp.vulnweb.com"