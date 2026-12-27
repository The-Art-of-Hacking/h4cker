# Building Your Own Cybersecurity and AI Lab

The following are some tips and instructions on how you can build your own lab for cybersecurity (offensive and defensive techniques), as well as to learn and experiment with AI.

## Building Your Own AI Lab

✨ You can access numerous resources and instructions on how to build your own AI lab at home and in the cloud in [this GitHub repository](https://github.com/santosomar/build-your-ai-lab).

## Pen Testing Linux Distributions

While most of the penetration testing tools can be downloaded in isolation and installed in many different operating systems, several popular security-related Linux distributions package hundreds of tools. These distributions make it easy for you to get started and not having to worry about many dependencies, libraries, and compatibility issues you may encounter. The following are the three most popular Linux distributions for ethical hacking (penetration testing): 

- [Kali Linux](https://www.kali.org): probably the most popular distribution of the three. This distribution is primarily supported and maintained by Offensive Security and can be downloaded from https://www.kali.org. You can easily install it in bare-metal systems, virtual machines, and even in devices like the Raspberry Pi, Chromebooks, and many others.
Note: The folks at Offensive Security have created a free training and book that guides you how to install it in your system. Those resources can be accessed at: https://kali.training 

- [Parrot](https://www.parrotsec.org): is another popular Linux distribution used by many pen testers and security researchers. You can also install it in bare-metal and in virtual machines. You can download Parrot from https://www.parrotsec.org

- [BlackArch Linux](https://blackarch.org): this distribution comes with over 2300 different tools and packages and it is also gaining popularity. You can download BlackArch Linux from: https://blackarch.org

- [The PenTesters Framework (PTF)](https://github.com/trustedsec/ptf): a Python script designed for Debian/Ubuntu/ArchLinux based distributions to create a similar and familiar distribution for Penetration Testing. Created by David Kennedy and maintained by the community.

- [Pentoo Linux](https://www.pentoo.ch/):Pentoo is a Live CD and Live USB designed for penetration testing and security assessment. Pentoo Linux is a distribution that is designed to be free of the systemd init system. Pentoo is based on Gentoo Linux and is specifically tailored for penetration testing and security auditing. It focuses on providing a lightweight and flexible environment for security professionals and enthusiasts. One of the defining characteristics of Pentoo Linux is its avoidance of systemd as the init system. Instead, Pentoo uses the OpenRC (Open Runlevel Configuration) init system, which is known for its simplicity and ease of customization. OpenRC is an alternative init system that provides similar functionality to systemd but with a different approach. By using OpenRC, Pentoo Linux aims to offer a systemd-free environment while maintaining its focus on security testing and auditing tools. 

- [Kali MCP Server](https://github.com/Wh0am123/MCP-Kali-Server): a lightweight API bridge that connects MCP Clients (e.g., Claude Desktop, 5ire) to the API server, allowing execution of Linux terminal commands. It enables running tools like nmap, nxc, curl, wget, gobuster, and supports AI-assisted penetration testing, solving CTF web challenges in real time, and helping with HTB or THM machines.

- [SSJ](https://github.com/thirdbyte/ssj): a Docker-based helper that adds Kali Linux pentest and forensic tools to an everyday Linux distribution.


## Privacy Oriented Distributions

- [Tails](https://tails.net/)
- [Whonix](https://www.whonix.org/)
- [Qubes OS](https://www.qubes-os.org/)
- [Ubuntu Privacy Remix](http://www.privacyremix.org/)
- [Subgraph OS](https://subgraph.com/sgos/)

## WebSploit Labs: A Convenient, Simple, Yet Powerful Learning Environment

[WebSploit Labs](https://websploit.org/) is a learning environment created by [Omar Santos](https://omarsantos.io) for different Cybersecurity Ethical Hacking ( Penetration Testing) training sessions delivered at [DEFCON](https://www.wallofsheep.com/blogs/news/packet-hacking-village-workshops-at-def-con-26-finalized), [DEF CON Red Team Village](https://redteamvillage.io), [O'Reilly Live Training (foremely known as Safari)](https://learning.oreilly.com/search/?query=omar%20santos&extended_publisher_data=true&highlight=true&include_assessments=false&include_case_studies=true&include_courses=true&include_playlists=true&include_collections=true&include_notebooks=true&is_academic_institution_account=false&source=user&formats=live%20online%20training&sort=relevance&facet_json=true&page=0&include_facets=false&include_scenarios=true&include_sandboxes=true&json_facets=true), and many other conferences and forums. 

The purpose of this VM is to have a lightweight (single VM) with a few web application penetration testing tools, as well as vulnerable applications.

## Vulnerable Servers and Applications

There are several intentionally vulnerable applications and virtual machines that you can deploy in a lab (safe) environment to practice your skills. You can also run some of them in Docker containers. 

Go to the [Vulnerable Servers Section](https://github.com/The-Art-of-Hacking/art-of-hacking/tree/master/vulnerable-servers) of this GitHub repository to obtain a list of dozens of vulnerable applications and VMs that can be used to practice your skills.

- [SecGen](https://github.com/cliffe/SecGen): generates randomized vulnerable virtual machines for labs and CTF events.


# Ludus Environment in Proxmox

[Ludus](https://docs.ludus.cloud/) is built on Proxmox. It enables advanced automation while still allowing easy manual modifications or setup of virtual machines and networks.
Ludus is implemented as a server that runs Packer and Ansible to create templates and deploy complex cyber environments from a single configuration file. Ludus is accessed via the Ludus CLI (client) or the Proxmox web interface. Normal users should not need to access Ludus via SSH.

## Cloud-Based Cyber Ranges
- [Awesome Cloud Labs](https://github.com/iknowjason/Awesome-CloudSec-Labs): A list of free cloud native security learning labs. Includes CTF, self-hosted workshops, guided vulnerability labs, and research labs.
- [PurpleCloud](https://github.com/iknowjason/PurpleCloud):  Cyber Range environment created by [Jason Ostrom](https://twitter.com/securitypuck) using Active Directory and automated templates for building your own Pentest/Red Team/Cyber Range in the Azure cloud!
- [OpenClaw 🦞 and DefenseClaw lab](https://developer.cisco.com/learning/labs/OpenClawSecurity/why-openclaw-%f0%9f%a6%9e-needs-defenseclaw/): OpenClaw is designed to run tools, touch files, and connect extra capabilities through skills, plugins, and MCP servers. In this lab you will use it the way a normal team would: install it, point it at the lab-provided model endpoint, and prove the agent is alive. Then you will watch how quickly the trust boundary changes when a believable helper turns malicious.
- [Create A VPS On Google Cloud Platform Or Digital Ocean Easily With The Docker For Pentest](https://github.com/aaaguirrep/offensive-docker-vps)
- [How to Build a Cloud Hacking Lab](https://www.youtube.com/watch?v=4s_3oNwqImo)
- [Splunk Attack Range](https://github.com/splunk/attack_range)
- [SOC Home Lab](https://github.com/szzxli/soc-home-lab): Free, MIT-licensed defensive home lab built on synthetic data. Includes a Terraform AWS mini-SOC (CloudTrail, GuardDuty, Security Hub), a CloudTrail IOC analyzer with an in-browser demo, phishing header analysis, ELF binary triage, and CISA KEV threat-hunting packs.

## Additional Resources
[This repository from @reswob10](https://github.com/reswob10/HomeLabResources) is an amazing resource. It includes references of blogs and videos that explain different lab setup, tools, and automation.
