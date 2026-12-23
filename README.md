<p align="center">
    <img src="rooti-logo.png" alt="Rooti Logo" width="350" style="margin: auto">
</p>

# Rooti
Fun Linux LKM rootkit I made for learning more about how the kernel works.<br>
Supports the x86-64 architecture and tested on Linux 6.8.0<br>
**This software is provided for educational and research purposes only**.

## Features
* Privilege escalation to root
* Hiding files & directories
* Hiding processes
* Hiding TCP & UDP connections
* Hiding network packets
* Hiding logged in users
* Hiding the module itself
* Bypassing the local firewall
* Rigging system PRNG utils (/dev/random & /dev/urandom)
* Self unloading from within kernel mode

## Configuration
Rooti is configurable at build time using macro flags and this:
```c
const struct rooti_config rooti_config;
```
The user must provide a definition for the constant (see [`config.h`](src/config.h)).

#### Config Flags
| Flag                                  | Description                                                        |
| :------------------------------------ | :----------------------------------------------------------------- |
| `ROOTI_CONFIG_HIDE_CHILD_PROCS`       | Hide all child processes along with the ancestor                   |
| `ROOTI_CONFIG_PCAP_FILTER_METHOD_BPF` | Filter packets using a BPF program instead of a rules-based policy |
| `ROOTI_CONFIG_USE_FENTRY_OFFSET`      | Avoid ftrace recursion by skipping fentry instructions             |

#### Debug Flags
| Flag                  | Description                             |
| :-------------------- | :-------------------------------------- |
| `ROOTI_DEBUG_SHOWME`  | Don't hide the module from userspace    |
| `ROOTI_DEBUG_LOGGING` | Write debug messages to the kernel log  |

#### Configuration Structure
| Field                       | Description                               |
| :-------------------------- | :---------------------------------------  |
| `hidden_files`              | List of filenames to hide                 |
| `hidden_files_prefixes`     | List of prefixes of filenames to hide     |
| `hidden_files_suffixes`     | List of suffixes of filenames to hide     |
| `hidden_users`              | List of users whose sessions to hide      |
| `hidden_tcp_ports`          | List of TCP ports of connections to hide  |
| `hidden_udp_ports`          | List of UDP ports of connections to hide  |
| `pcap_policy` / `pcap_prog` | Policy / BPF program for packets to hide  |
| `firewall_policy`           | Policy for local firewall overrides       |
