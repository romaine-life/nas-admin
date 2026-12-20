// ix/nas-admin's doors (kb ix-doors-declared-in-c-generated-at-build; ix/decl's decl_doors.h): what it reaches
// outside ix. The build makes the only code that calls it (<nas_admin_doors.h>), and ix.exe says it in its record. Its
// SSH to the NAS is ix/ssh-world's door; the DSM password is ix's secret (ix/secrets), from the wad.
#define NAS_ADMIN_DOORS(IN, OUT, KEEPS)                                                                            \
    OUT(dsm, "https://nas.home.romaine.life:5001", DECL_DOOR_BY_TOKEN,                                             \
        "the NAS's DSM web API: signing in as its admin and the settings its web API sets")                        \
    OUT(files, "smb://NelsonNAS/files", 0,                                                                         \
        "the NAS's files share, which `nas setup-machine` names in this PC's git config as safe.directory "        \
        "(src/setup.c's NAS_ADMIN_TRUST), for git outside ix to work in the repos there; ix opens nothing on it. "  \
        "To go, as ix reaches no outside system while it runs (kb absorbed-systems-during-genesis)")
