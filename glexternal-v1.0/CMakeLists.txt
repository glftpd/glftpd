include(CheckCSourceCompiles)
include(CMakePushCheckState)

add_library(glexternal_common STATIC
    common/acl.c
    common/compare.c
    common/dirlog.c
    common/flags.c
    common/groupfile.c
    common/json_out.c
    common/logwtmp.c
    common/nukelog.c
    common/pwent.c
    common/realpath.c
    common/units.c
    common/userfile.c
    common/util.c
)
target_include_directories(glexternal_common PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(glexternal_common PUBLIC glftpd_common_flags)

set(GL_EXTERNAL_LINK_FLAGS "")
if(GL_STATIC_EXE_FLAG)
    set(GL_EXTERNAL_LINK_FLAGS "${GL_STATIC_EXE_FLAG}")
endif()

if(GL_STATIC_EXE_FLAG STREQUAL "-static-pie")
    target_compile_options(glexternal_common PRIVATE -fPIE)
endif()

# Probe ncurses linkage matching the external executable link mode (static/static-pie vs dynamic)
set(_GL_CURSES_INC "")
set(_GL_CURSES_LIB_DIRS "")
if(CMAKE_SYSTEM_NAME STREQUAL "FreeBSD" AND EXISTS "/usr/local/include")
    list(APPEND _GL_CURSES_INC "-I/usr/local/include")
    if(EXISTS "/usr/local/lib")
        list(APPEND _GL_CURSES_LIB_DIRS "-L/usr/local/lib")
    endif()
endif()

set(GL_CURSES_LIBS "")
foreach(_curses_cand "-lncurses;-ltinfo" "-lncurses" "-lncurses;-lgpm;-ltinfo")
    if(NOT GL_CURSES_LIBS)
        string(MAKE_C_IDENTIFIER "GL_HAS_CURSES_${_curses_cand}" _cache_var)
        cmake_push_check_state(RESET)
        if(_GL_CURSES_INC)
            set(CMAKE_REQUIRED_INCLUDES "/usr/local/include")
        endif()
        if(GL_STATIC_EXE_FLAG STREQUAL "-static-pie")
            set(CMAKE_REQUIRED_FLAGS "-fPIE")
        endif()
        set(_req_link_opts ${GL_EXTERNAL_LINK_FLAGS} ${_GL_CURSES_LIB_DIRS})
        if(_req_link_opts)
            set(CMAKE_REQUIRED_LINK_OPTIONS ${_req_link_opts})
        endif()
        set(CMAKE_REQUIRED_LIBRARIES ${_curses_cand})
        check_c_source_compiles("#include <curses.h>\nint main(void) { initscr(); endwin(); return 0; }\n" ${_cache_var})
        cmake_pop_check_state()
        if(${_cache_var})
            set(GL_CURSES_LIBS ${_curses_cand})
        endif()
    endif()
endforeach()

if(NOT GL_CURSES_LIBS)
    message(FATAL_ERROR "Unable to find a working ncurses link configuration for flags '${GL_EXTERNAL_LINK_FLAGS}'")
endif()
message(STATUS "  ncurses libs:       ${GL_CURSES_LIBS}")

function(gl_add_external target_name)
    add_executable("${target_name}" ${ARGN})
    target_link_libraries("${target_name}" PRIVATE glftpd_common_flags)
    if(GL_STATIC_EXE_FLAG STREQUAL "-static-pie")
        target_compile_options("${target_name}" PRIVATE -fPIE)
    endif()
    if(GL_EXTERNAL_LINK_FLAGS)
        target_link_options("${target_name}" PRIVATE ${GL_EXTERNAL_LINK_FLAGS})
    endif()
    gl_maybe_strip("${target_name}")
    install(TARGETS "${target_name}" RUNTIME DESTINATION bin)
endfunction()

gl_add_external(reset reset/reset.c)
target_link_libraries(reset PRIVATE glexternal_common)

gl_add_external(stats stats/stats.c)
target_link_libraries(stats PRIVATE glexternal_common)

gl_add_external(nuker nuker/nuke.c nuker/nuker.c)
target_link_libraries(nuker PRIVATE glexternal_common)

gl_add_external(gl_spy spy/spy.c spy/menu.c)
target_link_libraries(gl_spy PRIVATE glexternal_common ${GL_CURSES_LIBS})
if(_GL_CURSES_INC)
    target_include_directories(gl_spy PRIVATE "/usr/local/include")
endif()
if(_GL_CURSES_LIB_DIRS)
    target_link_options(gl_spy PRIVATE ${_GL_CURSES_LIB_DIRS})
endif()

gl_add_external(useredit useredit/useredit.c useredit/menu.c)
target_link_libraries(useredit PRIVATE glexternal_common ${GL_CURSES_LIBS})
if(_GL_CURSES_INC)
    target_include_directories(useredit PRIVATE "/usr/local/include")
endif()
if(_GL_CURSES_LIB_DIRS)
    target_link_options(useredit PRIVATE ${_GL_CURSES_LIB_DIRS})
endif()

gl_add_external(glcompile glstrings/glcompile.c)
gl_add_external(gldump glstrings/gldump.c)

set(GLSTRINGS_TXT "${CMAKE_CURRENT_SOURCE_DIR}/glstrings/glstrings.txt")
set(GLSTRINGS_BIN "${CMAKE_CURRENT_BINARY_DIR}/glstrings.bin")

if(GL_COMPILE_HOST_BIN)
    set(_GLCOMPILE_CMD "${GL_COMPILE_HOST_BIN}")
    set(_GLCOMPILE_DEP "")
else()
    set(_GLCOMPILE_CMD "$<TARGET_FILE:glcompile>")
    set(_GLCOMPILE_DEP glcompile)
endif()

add_custom_command(
    OUTPUT "${GLSTRINGS_BIN}"
    COMMAND "${_GLCOMPILE_CMD}" "${GLSTRINGS_TXT}" "${GLSTRINGS_BIN}"
    DEPENDS "${GLSTRINGS_TXT}" ${_GLCOMPILE_DEP}
    COMMENT "Compiling glstrings.bin from glstrings.txt"
    VERBATIM)

add_custom_target(glstrings ALL DEPENDS "${GLSTRINGS_BIN}")
install(FILES "${GLSTRINGS_BIN}" DESTINATION bin)
