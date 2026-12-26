# Templates for rental platforms

Files only: nothing here is published on a platform.

| Platform | Use | Why |
|---|---|---|
| vast.ai | `vast/onstart.sh` in a **VM** template (Ubuntu 24.04) | ordinary vast containers cannot mount ramfs, and the node refuses to keep audit keys anywhere else |
| Lium | the image from `../docker`, start command `platforms/lium/start.sh`, a volume at `/data` | the container disk does not outlive the pod |

For both:

- choose an on-demand machine, not an interruptible one. Power lost while an order is being audited can cost half of the bond;
- choose the exact card from `../support-table.json` ("Server Edition" is part of the name);
- map one TCP port to 18464 and pass the outside address and port;
- the operator's private key is never needed on the machine. Do not put it in a template variable.

`vast/onstart.sh` and `lium/start.sh` have not been run on the platforms.
