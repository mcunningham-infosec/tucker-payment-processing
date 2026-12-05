#!/usr/bin/env bash
# soc-watch.sh - log the server's load, memory and the SOC collector's use every 15 seconds (for load tests).
#   sudo bash /opt/tucker/deploy/soc-watch.sh start     # runs in the background for 2 hours, writes /var/tmp/soc-watch.log
#   sudo bash /opt/tucker/deploy/soc-watch.sh show      # the last 12 lines
# Tucker Payment Processing by Michael Cunningham. (c) 2026. Built with AI-assisted development.
LOG=/var/tmp/soc-watch.log
case "${1:-show}" in
  start)
    systemd-run --quiet --unit=soc-watch --collect bash -c '
      for i in $(seq 480); do
        mem=$(free -m | awk "/Mem/{print \$3\"MB used, \"\$7\"MB free\"}")
        soc=$(( $(systemctl show tucker-soc -p MemoryCurrent --value) / 1048576 ))
        cpu=$(( $(systemctl show tucker-soc -p CPUUsageNSec --value) / 1000000000 ))
        conns=$(ss -Htn state established "( sport = :443 or sport = :80 )" | wc -l)
        echo "$(date +%T) load $(cut -d" " -f1-3 /proc/loadavg) | $mem | soc ${soc}MB, ${cpu}s cpu total | web conns $conns"
        sleep 15
      done' 
    sleep 1; echo "soc-watch started: $LOG" ;;
  show) journalctl -u soc-watch -n 12 --no-pager -o cat ;;
esac
