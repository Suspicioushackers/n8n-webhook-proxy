FROM docker.io/n8nio/n8n:next

# Render Free injects $PORT dynamically; map it to N8N_PORT before booting n8n.
ENTRYPOINT ["/bin/sh", "-c", "export N8N_PORT=\"${PORT:-5678}\"; exec tini -- /docker-entrypoint.sh \"$@\"", "--"]
