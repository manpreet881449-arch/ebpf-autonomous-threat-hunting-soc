#!/bin/bash
mkdir -p /tmp/labtest /var/lib/soar/evidence /var/log/soar

# Fake "malicious" process tree (the only thing we will ever suspend in tests)
cat > /tmp/labtest/lab_payload.sh <<'EOF'
#!/bin/bash
sleep 3000 &
sleep 3000 &
wait
EOF
chmod +x /tmp/labtest/lab_payload.sh
/tmp/labtest/lab_payload.sh &

exec python3 /opt/soar/response_agent.py