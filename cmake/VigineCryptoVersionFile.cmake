# The version of VigineCrypto, read from the VERSION file at the root: X.Y.Z, or X.Y.Z.dev-A.B.C when the counters of the changes since
# that release are written beside it; a file without them reads dev-0.0.0. The released part alone is the version of the project
# and of the package; the counters stay separate.
include_guard(GLOBAL)

# Reads the file `version_file` and sets in the caller's scope VERSION_FILE_RELEASED (X.Y.Z), VERSION_FILE_DEV_COUNTERS (A.B.C,
# "0.0.0" when the file holds none) and VERSION_FILE_BREAKS (A). A file of neither form stops the configure with its content named.
function(viginecrypto_read_version_file version_file)
    file(READ "${version_file}" version_text)
    string(STRIP "${version_text}" version_text)
    set(counter "(0|[1-9][0-9]*)")
    if(version_text MATCHES "^([0-9]+)\\.([0-9]+)\\.([0-9]+)$")
        set(counters "0.0.0")
        set(breaks 0)
    elseif(version_text MATCHES "^([0-9]+)\\.([0-9]+)\\.([0-9]+)\\.dev-${counter}\\.${counter}\\.${counter}$")
        set(counters "${CMAKE_MATCH_4}.${CMAKE_MATCH_5}.${CMAKE_MATCH_6}")
        set(breaks "${CMAKE_MATCH_4}")
    else()
        message(FATAL_ERROR "VERSION file must hold X.Y.Z or X.Y.Z.dev-A.B.C, got '${version_text}'")
    endif()
    set(VERSION_FILE_RELEASED "${CMAKE_MATCH_1}.${CMAKE_MATCH_2}.${CMAKE_MATCH_3}" PARENT_SCOPE)
    set(VERSION_FILE_DEV_COUNTERS "${counters}" PARENT_SCOPE)
    set(VERSION_FILE_BREAKS "${breaks}" PARENT_SCOPE)
endfunction()
