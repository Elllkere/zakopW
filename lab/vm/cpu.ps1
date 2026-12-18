# Keep the CPU model identical on the offline probe, measurement and Discord VMs.
param([switch]$Emulate)
if($Emulate){
    '-accel','tcg,thread=multi','-cpu','max'
}else{
    '-accel','whpx','-cpu','max,tsc-deadline=off'
}
