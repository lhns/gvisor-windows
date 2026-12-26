#!/system/bin/bbstatic sh
# Probe stub for apexd (flattened-APEX variant): bind the unpacked APEXes,
# publish apex-info-list.xml, set apexd.status. --bootstrap binds only.
B=/system/bin/bbstatic
for d in /system/apex-flat/*@*; do
  n=${d##*/}; m=${n%@*}
  $B mountpoint -q "/apex/$n" && continue
  $B mkdir -p "/apex/$n" "/apex/$m"
  $B mount --bind "$d" "/apex/$n" && $B mount --bind "$d" "/apex/$m"
done
$B cp /system/apex-flat/apex-info-list.xml /apex/apex-info-list.xml
$B cp /system/apex-flat/apex-info-list.xml /apex/.default-apex-info-list.xml
case "$1" in
  --bootstrap|--snapshotde|--unmount-all|--otachroot-bootstrap) exit 0 ;;
esac
/system/bin/setprop apexd.status starting
/system/bin/setprop apexd.status activated
/system/bin/setprop apexd.status ready
exec $B sleep 2147483647
