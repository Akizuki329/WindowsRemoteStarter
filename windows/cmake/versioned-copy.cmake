# Preserve stable installation names for SCM, COM and the signed manifest.
file(STRINGS "${HEADER}" line REGEX "^#define WRS_VERSION ")
string(REGEX MATCH "\"([^\"]+)\"" quoted "${line}")
set(version "${CMAKE_MATCH_1}")
get_filename_component(dir "${BINARY}" DIRECTORY)
get_filename_component(name "${BINARY}" NAME_WE)
get_filename_component(ext "${BINARY}" EXT)
configure_file("${BINARY}" "${dir}/${name}-${version}${ext}" COPYONLY)
