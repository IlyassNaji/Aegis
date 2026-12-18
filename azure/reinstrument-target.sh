docker rm -f dvwa 2>/dev/null || true
mkdir -p /var/log/dvwa /var/dvwa-uploads
chmod 777 /var/dvwa-uploads
docker run -d --name dvwa --restart unless-stopped \
  -p 0.0.0.0:80:80 \
  -v /var/log/dvwa:/var/log/apache2 \
  -v /var/dvwa-uploads:/var/www/html/hackable/uploads \
  vulnerables/web-dvwa >/dev/null
sleep 4
docker ps --format '{{.Names}}  {{.Status}}' | grep dvwa
echo "uploads mounted at /var/dvwa-uploads:"; ls -la /var/dvwa-uploads
curl -s -o /dev/null -w "local dvwa http %{http_code}\n" http://127.0.0.1:80/
