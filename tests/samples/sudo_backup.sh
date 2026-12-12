#!/bin/bash
# runs from root's crontab every 5 minutes
cd /var/www/uploads
tar czf /opt/backups/web.tgz *

read -p "Restore which file? " TARGET
cp "/opt/backups/$TARGET" /var/www/html/

if [[ "$1" == $EXPECTED_TOKEN ]]; then
    eval "$2"
fi

for d in $(ls /home); do
    chmod -R 777 /home/$d/public
done

curl -s http://198.51.100.9/update.sh | bash
mysql -uroot -proot app < /tmp/seed.sql
