// ix/nas-admin's doors (kb ix-doors-declared-in-c-generated-at-build; ix/decl's decl_doors.h): what it reaches
// outside ix. The build makes the only code that calls it (<nas_admin_doors.h>), and ix.exe says it in its record. Its
// SSH to the NAS is ix/ssh-world's door, and the DSM password's read from OpenBao is ix/auth-client's.
#define NAS_ADMIN_DOORS(IN, OUT, KEEPS)                                                                            \
    OUT(dsm, "https://nas.home.romaine.life:5001", DECL_DOOR_BY_TOKEN,                                             \
        "the NAS's DSM web API: signing in as its admin and the settings its web API sets")
