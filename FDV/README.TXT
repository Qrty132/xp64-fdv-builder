
Instructions at http://www.vorck.com/windows/

Long story short, you drag and drop all of these files into i386 and replace what's there.

Or better yet, use HFSLIP to create a fully patched Windows XP with all hotfixes slipstreamed.

How to add things: if you want COM or DTC for example, uncomment them in SYSOC.INF or SYSSETUP.INF.

For updates, use Muppet Hunter's list: http://www.vorck.com/windows/hotfixes_xp.html

Yes, I know nLite exists. This is just to provide a complimentary fileset since I did one for Windows 2000.

Fileset 4 June 20, 2010
A lot of INF bugs fixed, but new WMP.INF bug -introduced-
More componentization

Fileset 3b4 May 20, 2010
"No explorer when installing without IE" bug fixed
Bugs in several INF files fixed (references to files not copied, attempts to register files that cannot be registered, etc)

Fileset 3b2 May 14, 2010
Added "Add/Remove XP components at setup" during installation

Fileset 3b1 March 9, 2010
Nonpublic, minor changes too small to document

Fileset 3a issued March 8, 2010
A few more small files, HIVECLS error fixed, recycle bin icon still messed up. Any ideas?
Adobe CS4 incompatability solved
Restored non-US keyboards (disabling them was deliberate for testing). To install them, simply delete INTL.INF in *my* fileset, which will cause HFSLIP to use the unmodified default one
Finally zapped that idiotic my documents icon
I -still- don't care to support DOS installs but it's there; if it goes wrong it's up to you to fix it though. See DOSNET.INF

Fileset 3 issued March 3, 2010
A few more IE files moved to IE.INF
Some of my files renamed to end with underscore _ for consistency
All foreign keyboards, fonts, and a few system files removed to separate section, thanks again tommyp
FDV custom US keyboard added. See the JPG file -- it takes the US 'board and simply adds several useful characters to the CTRL key (just like the Shift key)
Terminal Server stuff removed
Small wallpaper bugfix, small recycle bin icon fix
Many new tweaks added to AXANT5.INF, and about a dozen fixed. It's amazing how many sites reprint non-working tweaks because they never tested them

Fileset 2d issued February 25, 2010
Keyboards, IPX/SPX moved to separate sections.
Thanks to TommyP for pointing out several stray files like PNG files that went with stuff I'd already removed
Lightning wallpaper

Fileset 2c issued February 19, 2010
Please note that the very first boot after installing can seem to take forever. I mean you'll see that hourglass for about a full minute. This is the one and only time booting will take this long.
Quicklaunch redone, it has its own INF now
Made separate sections in TXTSETUP and LAYOUT for core windows files
Had forgotten to remove SAPI and Telnet, they're out now
RPCSS security loosened for admins to run remote tools (same as my win2k settings)
FLTMGR, the minifilters, are now built in and reg settings are now in HIVESYS
IE now only installs the core by default, not the whole shebang
Smart card service was removed but there are itunes dependencies, so I created itunes.inf. To use it, uncomment it in SYSSETUP.INF.
Terminal Server gone.
Dll registration errors during setup greatly reduced.

Fileset 2b issued February 3, 2010
Optionalized Active Directory
Removed some media junk from HIVECLS -- references to SNDREC32, for example, or AVI handler CLSIDs that are only going to change when you install your own media player.
AOL art files - I owe a lot to the STRINGS utility from sysinternals 
IE installs by default; use DeletePartial in SYSSETUP to remove it
DELDIRS.CMD deletes several empty directories (called for first time in HFSLIP 1.79 beta E, thanks TommyP)
Axant5 fixes the Fisher-Price icons and returns them to normal NT icons
Optionalizing IE based on my own Win2k work
Added a DOSNET so this is compatable with DOS based installs. I did NOT test this, and if you have fixes, send them, because otherwise I don't give a damn about DOS installs.

Fileset 2a issued January 16, 2010
Added detection strings for boot time drivers (intel only). I grabbed these off of the Intel website. To avoid copy errors, I'd have to give you the files, so the copyfiles are commented out for now.
Find "ADDITIONAL SETUP DRIVERS" in TXTSETUP to see what I'm talking about.

Fileset 2 issued January 14, 2010
Miscellaneous files removed from the components listed below that were left over
Cleaned up HIVESYS.INF
Added to IE.INF, but it's not ready yet
Added the FINAL1 and FINAL2 inf files, so that users can pick files to copy over, register, and then delete -- all before install -- to satisfy all XP users (done for you and your users, Bold)

Fileset 1 issued January 7, 2010
This fileset prevents the installation of the following MAJOR components:
COM, DTC, WBEM, DotNET 2
This fileset prevents the installation of the following MINOR components:
Optional Net Components
Autoupdates
Autoupdates for Root Certs
Accessories
Message Queueing
Multimedia themes (cursors, sound effects, that kind of thing)
KOC
Communications apps
Optional utils, but calc and paint -are- installed by default
Games (all, including offline ones, online ones, and pinball)
Wordpad
Fax
Tablet PC
Media Center
IIS
Media player (including obsolete remnants from v6 and v7)
Add-on DRM
WMP skins
MSN messenger and explorer
Application compatability
MS Info
Network Plug and Play autodiscovery
PC Health
graphical multiuser logon selection (i.e. click on a picture to log on)
Net Meeting
Task scheduler
Firewall (you bought a hardware firewall, right?)
BITS
SAPI (the voices and characters)
Macrovision disc driver
Troubleshooter
MS Outlook and address book
Movie maker
Pictures of controllers
VGX and obsolete Flash for IE
Search dog (he is not switched off, he is removed and cannot be switched on)
Obsolete Bluetooth devices
MS proprietary photo crap

The registry HIVE files have been gutted.
The timezone information has been reapaired in HIVESFT.INF. (Correct as of January 2009).
