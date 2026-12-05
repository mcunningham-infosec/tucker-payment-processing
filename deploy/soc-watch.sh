#!/usr/bin/env bash
# soc-watch.sh - log the server's load, memory and the SOC collector's use every 15 seconds (for load tests).
#   sudo bash /opt/tucker/deploy/soc-watch.sh start     # runs in the background for 2 hours (journal unit soc-watch)
#   sudo bash /opt/tucker/deploy/soc-watch.sh show      # the last 12 lines
# Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
case "${1:-show}" in
  start)
    systemctl stop soc-watch 2>/dev/null
    systemd-run --quiet --unit=soc-watch --collect /bin/bash "$(readlink -f "$0")" loop
    echo "soc-watch started (sudo bash $0 show)" ;;
  loop)
    for i in $(seq 480); do
      mem=$(free -m | awk '/Mem/{print $3"MB used, "$7"MB free"}')
      soc=$(( $(systemctl show tucker-soc -p MemoryCurrent --value) / 1048576 ))
      cpu=$(( $(systemctl show tucker-soc -p CPUUsageNSec --value) / 1000000000 ))
      app=$(( $(systemctl show tucker -p MemoryCurrent --value) / 1048576 ))
      conns=$(ss -Htn state established '( sport = :443 or sport = :80 )' | wc -l)
      echo "$(date +%T) load $(cut -d' ' -f1-3 /proc/loadavg) | $mem | soc ${soc}MB ${cpu}s-cpu | app ${app}MB | web conns $conns"
      sleep 15
    done ;;
  show) journalctl -u soc-watch -n 12 --no-pager -o cat ;;
esac
