# fileverify

`fileverify` is a CLI for comparing removable media and NAS backups by cached BLAKE3 file contents.

MVP commands:

```bash
fileverify cache init /Volumes/SD_Card
fileverify scan /Volumes/SD_Card/DCIM
fileverify compare /Volumes/SD_Card /srv/share
```

## License

MIT
