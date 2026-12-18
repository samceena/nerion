# Run from the repo root using make demo-gif
# This run needs Docker running and vhs installed.
Output docs/demo.gif

Require make
Require kind
Require kubectl

Set Shell bash
Set FontSize 14
Set Width 1400
Set Height 800

# Off camera: create the cluster and install Calico, so the GIF skips the slow setup.
Hide
Type "make demo > /dev/null 2>&1; clear"
Enter
Wait@10m
Show

# On camera: a rerun on the ready cluster, slowed down so each step can be read.
Type "PAUSE=2 make demo"
Enter
Wait@10m
Sleep 4s