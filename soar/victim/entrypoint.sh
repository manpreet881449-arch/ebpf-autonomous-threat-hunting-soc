#!/bin/bash
mkdir -p /tmp/labtest /var/lib/soar/evidence /var/log/soar

# Self-expiring block list inside this container's own network namespace.
# Every blocked address carries a timeout, so a block removes itself.
if nft list table inet soar >/dev/null 2>&1; then
  echo "firewall table inet soar already present"
else
  nft add table inet soar \
  && nft add set inet soar blocked '{ type ipv4_addr; flags timeout; }' \
  && nft add chain inet soar input '{ type filter hook input priority 0; policy accept; }' \
  && nft add chain inet soar output '{ type filter hook output priority 0; policy accept; }' \
  && nft add rule inet soar input ip saddr @blocked drop \
  && nft add rule inet soar output ip daddr @blocked drop \
  && echo "firewall ready: nft set inet soar blocked" \
  || echo "WARNING: firewall setup failed (NET_ADMIN or nftables missing); block_ip will fail"
fi

# Fake "malicious" process tree (the only thing the agent may ever suspend)
cat > /tmp/labtest/lab_payload.sh <<'EOF'
#!/bin/bash
sleep 3000 &
sleep 3000 &
wait
EOF
chmod +x /tmp/labtest/lab_payload.sh
/tmp/labtest/lab_payload.sh &

exec python3 /opt/soar/response_agent.py