# Galaxy::Body plugin script hook.
#
# Intentionally empty: the BIF declarations are loaded automatically from
# lib/bif/__load__.zeek.  The sensor site script is installed under
# share/zeek/site and loaded by sensor.zeek via @load ./galaxy-body, so this
# file only exists because zeek_add_plugin() packages a scripts/ directory.
