# NT5 / Windows 2000-Style Resources (`NT5-resources/`)

## Source & Credits

The NT5 resource files and scripts in this folder come from the **eXPerience2K** project:

- **eXPerience2K (GitHub):** <https://github.com/Somehowfreename/eXPerience2K>

*(Full credit to the eXPerience2K author and contributors for creating and maintaining the classic Windows 2000 / NT5 visual resources and patching scripts. All Windows branding, icons, and sound assets remain the property of their respective copyright holders—primarily Microsoft—and if you supply separate sound files inside `Sounds/`, credit their source here as well.)*

## Expected Folder Layout

P22 expects a flattened layout with `eXPerience2K/`, `scripts/`, and `Sounds/` directly inside `NT5-resources/`:

```text
NT5-resources/
├── eXPerience2K/
├── scripts/
├── Sounds/
└── README.md
```

*(Note: Keep the original folder casing for `eXPerience2K/`, `scripts/`, and `Sounds/` as expected by `../stages/nt5_resources.py`.)*

## How This Folder Is Used in P22

When you build with `--nt5-resources`, `build.py` runs `../stages/nt5_resources.py` as the final modification stage before `mkisofs` builds the ISO to permanently apply:

- **PE resource patches** from `eXPerience2K/` and `scripts/`
- **Windows NT Workstation branding**
- **NT5 sound files** from `Sounds/`

## Usage

Use the default `NT5-resources/` folder:

```zsh
python3 build.py --post-sp2 --rebuild-base --nt5-resources --out xp_x64_post_sp2_fdv_test.iso
```

Or pass a custom directory path:

```zsh
python3 build.py --post-sp2 --rebuild-base --nt5-resources /path/to/NT5-resources --out xp_x64_post_sp2_fdv_test.iso
```
