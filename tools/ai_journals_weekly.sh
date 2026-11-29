#!/bin/bash
# A88 шаг 7: еженедельный прогон архиватора журналов ИИ (launchd на Маке, воскресенье 03:30 Берлин = 02:30 UTC).
# Архив + cryptcheck → DELETE (archive_ai_journals.py --apply). VACUUM — только с флагом --vacuum (тихий момент, свой сторож).
# Ночная пачка A132 (tv_quiet_zoom.py batch) не пересекается: ждём её конца до A88_WAIT_UNTIL, иначе пропуск.
# Переменные для тестов: A88_ARCHIVER (команда архиватора), A88_BUSY_PATTERN, A88_WAIT_UNTIL (ЧЧ:ММ), A88_POLL_S, A88_LOG.
set -u
cd "$(dirname "$0")/.." || exit 2
LOG=${A88_LOG:-$HOME/aia/logs/ai-journals-weekly.log}
ARCH=${A88_ARCHIVER:-python3 tools/archive_ai_journals.py}
BUSY=${A88_BUSY_PATTERN:-tv_quiet_zoom.py batch}
UNTIL=${A88_WAIT_UNTIL:-04:00}
POLL=${A88_POLL_S:-60}
VAC=0; [ "${1:-}" = "--vacuum" ] && VAC=1
mkdir -p "$(dirname "$LOG")"
log() { echo "$(date '+%Y-%m-%d %H:%M:%S') $*" | tee -a "$LOG"; }   # stdout — в launchd-лог (коорд. 29.11)
log "старт (vacuum=$VAC)"
while pgrep -f "$BUSY" >/dev/null; do
  if [[ "$(date +%H:%M)" > "$UNTIL" || "$(date +%H:%M)" == "$UNTIL" ]]; then
    log "ПРОПУСК: идёт «${BUSY}» и после ${UNTIL} — архив не запускаю (следующий прогон через неделю)"
    exit 0
  fi
  sleep "$POLL"
done
$ARCH --apply --days 30 </dev/null 2>&1 | tee -a "$LOG"; rc=${PIPESTATUS[0]}
log "apply rc=$rc"
if [ $rc -eq 0 ] && [ $VAC -eq 1 ]; then
  $ARCH --vacuum </dev/null 2>&1 | tee -a "$LOG"; rc=${PIPESTATUS[0]}
  log "vacuum rc=$rc"
fi
exit $rc
