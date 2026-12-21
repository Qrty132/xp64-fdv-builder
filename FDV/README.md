# FDVfiles for Windows XP (`FDV/`)

## Download

Download the original **FDVfiles for Windows XP** archive from Fred Vorck's archived page:

- **Wayback Machine Mirror:** <https://web.archive.org/web/20110429052312/http://www.vorck.com/windows/xpsp4.html>

Extract the untouched fileset directly into this `FDV/` directory.

## How This Folder Is Used in P22

- **No manual decompression required:** Leave `.IN_` and `.DL_` files compressed as downloaded. During a build, `stages/fdv_infs.py` copies only the static plain-text helper files (`DELDIRS.CMD`, `DELFILES-CREATOR.CMD`, `DESKTOP.SCF`, `LICENSE.TXT`, `README.TXT`).
- **x64 port source:** Because the original FDVfiles target Windows XP **x86**, P22 applies the actual XP x64 file, INF, and registry hive reductions from `../diffs_xp_x86/` rather than copying raw x86 `.INF` or `.DLL` files over `SOURCE/AMD64/`.

*(Placing this guide in `README.md` keeps the original `README.TXT` untouched, and `.md` files are ignored by the ISO build pipeline.)*

---

## Original FDVfiles Overview & Notes

Fred Vorck created FDVfiles for Windows XP as a complementary fileset to his Windows 2000 work (acknowledging that tools like nLite also exist).

### Original x86 Usage Notes

- **Manual method:** Drag and drop all files from the archive into `i386` and overwrite existing files.
- **Recommended original method:** Use **HFSLIP** to slipstream hotfixes and create a fully patched XP source (referencing Muppet Hunter's update list at `http://www.vorck.com/windows/hotfixes_xp.html`, historical link; main instructions originally at `http://www.vorck.com/windows/`).
- **Re-enabling components:** Uncomment entries such as COM or DTC in `SYSOC.INF` or `SYSSETUP.INF`.
- **Non-US keyboards:** Delete `INTL.INF` from the FDV fileset so HFSLIP falls back to the unmodified default file.
- **iTunes / Smart Card dependency:** Uncomment `itunes.inf` in `SYSSETUP.INF` if needed.
- **IE removal option:** Starting in Fileset 2b, IE installs by default; `DeletePartial` in `SYSSETUP` can be used to remove it. (Fileset 2c changed IE to install only the core by default.)
- **First-boot delay warning:** The very first boot after installation can appear to stall on the hourglass for roughly a full minute; this happens only on the first boot.
- **DOS-based installs:** A `DOSNET.INF` is included, though Fred explicitly notes he did not test or support DOS-based installs—if it breaks, fixes are up to the user.

### Components Prevented from Installing (Fileset 1 Baseline)

**Major components:**
- COM
- DTC
- WBEM
- .NET Framework 2

**Minor components:**
- Optional Net Components
- Automatic Updates
- Automatic Updates for Root Certificates
- Accessories
- Message Queueing
- Multimedia themes (cursors, sound effects, etc.)
- KOC
- Communications apps
- Optional utilities (`calc` and `paint` remain installed by default)
- Games (offline, online, and Pinball)
- WordPad
- Fax
- Tablet PC
- Media Center
- IIS
- Media Player (including obsolete v6 and v7 remnants)
- Add-on DRM and WMP skins
- MSN Messenger and MSN Explorer
- Application Compatibility
- MS Info
- Network Plug and Play autodiscovery
- PC Health
- Graphical multiuser logon selection (click-on-a-picture logon)
- NetMeeting
- Task Scheduler
- Firewall (assuming a hardware firewall)
- BITS
- SAPI (voices and characters)
- Macrovision disc driver
- Troubleshooter
- MS Outlook and Address Book
- Movie Maker
- Pictures of controllers
- VGX and obsolete Flash for IE
- Search dog (completely removed, cannot be switched on)
- Obsolete Bluetooth devices
- MS proprietary photo components

**Hives & timezones:**
- Registry hive files were heavily gutted.
- Timezone information in `HIVESFT.INF` was repaired (accurate as of January 2009).

### Release History (from Original `README.TXT`)

- **Fileset 4 (June 20, 2010)** — Fixed many INF bugs and expanded componentization, though a new `WMP.INF` bug was introduced.
- **Fileset 3b4 (May 20, 2010)** — Fixed the "no Explorer when installing without IE" bug and several INF bugs (references to uncopied files, attempts to register files that cannot be registered, etc.).
- **Fileset 3b2 (May 14, 2010)** — Added "Add/Remove XP components at setup" during installation.
- **Fileset 3b1 (March 9, 2010)** — Nonpublic release with minor undocumented changes.
- **Fileset 3a (March 8, 2010)** — Added small file changes; fixed a `HIVECLS` error (noting the Recycle Bin icon was still messed up); resolved Adobe CS4 incompatibility; restored non-US keyboards (previously disabled for testing; delete `INTL.INF` to restore default); removed the My Documents desktop icon; reiterated lack of support for DOS installs (`DOSNET.INF`).
- **Fileset 3 (March 3, 2010)** — Moved more IE files into `IE.INF`; renamed some files to end with `_` for consistency; split foreign keyboards, fonts, and a few system files into a separate section (thanks to `tommyp`); added FDV's custom US keyboard (see included JPG—adds useful characters on `CTRL` similar to `SHIFT`); removed Terminal Server components; minor wallpaper and Recycle Bin icon fixes; added many new tweaks to `AXANT5.INF` and fixed about a dozen broken ones commonly reprinted untested elsewhere.
- **Fileset 2d (February 25, 2010)** — Moved keyboards and IPX/SPX to separate sections; cleaned up stray files such as PNGs left over from removed components (thanks to TommyP); added the Lightning wallpaper.
- **Fileset 2c (February 19, 2010)** — Added the first-boot hourglass warning (~1 minute, once only); split Quick Launch into its own INF (`QCKLNCH.IN_`); created separate sections in `TXTSETUP` and `LAYOUT` for core Windows files; removed forgotten SAPI and Telnet files; loosened RPCSS security for admins running remote tools (matching Fred's Win2K settings); built in `FLTMGR` minifilters with registry settings moved to `HIVESYS`; switched IE to install only core components by default; removed Smart Card service and added `itunes.inf` for iTunes dependencies (uncomment in `SYSSETUP.INF`); removed Terminal Server; greatly reduced DLL registration errors during setup.
- **Fileset 2b (February 3, 2010)** — Made Active Directory optional; cleaned media leftovers from `HIVECLS` (e.g., `SNDREC32` references and AVI handler CLSIDs); removed AOL art files (crediting Sysinternals `STRINGS`); kept IE installed by default with `DeletePartial` in `SYSSETUP` to remove it; added `DELDIRS.CMD` to clean empty directories (first called in HFSLIP 1.79 beta E, thanks TommyP); used `AXANT5.INF` to restore classic NT icons in place of XP's "Fisher-Price" icons; applied Win2K-based IE optionalization work; added untested `DOSNET` for DOS-based installs.
- **Fileset 2a (January 16, 2010)** — Added Intel-only boot-time driver detection strings pulled from Intel's website (copy entries left commented out under `"ADDITIONAL SETUP DRIVERS"` in `TXTSETUP` since the driver files are not included).
- **Fileset 2 (January 14, 2010)** — Removed leftover miscellaneous files; cleaned up `HIVESYS.INF`; expanded work-in-progress `IE.INF`; added `FINAL1` and `FINAL2` INFs so users can copy, register, and delete custom files before install (requested for Bold and users).
- **Fileset 1 (January 7, 2010)** — Initial XP release removing the major and minor components listed above, gutting registry hives, and updating `HIVESFT.INF` timezone data to January 2009.
