# Shared output handling for regular-file corpus builders.
new_image_path() {
    case "$1" in
        /*) OUT="$1" ;;
        *) OUT="$PWD/$1" ;;
    esac
    if [[ -e "$OUT" || -L "$OUT" ]]; then
        printf 'Image output already exists: %s\n' "$OUT" >&2
        return 1
    fi
}

publish_image() {
    # Hard-link within the destination directory's filesystem. Unlike mv (even
    # with some no-clobber flags), link fails atomically if the name is taken.
    python3 -I -c '
import os, stat, sys
source, dest = sys.argv[1:]
info = os.lstat(source)
if not stat.S_ISREG(info.st_mode) or info.st_size <= 0:
    sys.exit("Expected a nonempty regular image: " + source)
os.link(source, dest, follow_symlinks=False)
' "$1" "$2"
}
