#!/bin/bash
set -e

if [ -f /run/secrets/id_isolate.pub ]; then
    cp /run/secrets/id_isolate.pub /home/siemctl/.ssh/authorized_keys
    chmod 600 /home/siemctl/.ssh/authorized_keys
    chown -R siemctl:siemctl /home/siemctl/.ssh
    echo "✅ Clé publique installée pour siemctl"
else
    echo "⚠️  Aucune clé publique trouvée à /run/secrets/id_isolate.pub — la connexion SSH par clé échouera"
fi

exec /usr/sbin/sshd -D
