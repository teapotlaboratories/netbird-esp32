# Changed by Teapot Laboratories since netbird-lite 0.3.0 (see CHANGELOG.md).
cmake_minimum_required(VERSION 3.16)
set(EXTRA_COMPONENT_DIRS
    "${CMAKE_CURRENT_LIST_DIR}/../../components"
    "$ENV{IDF_PATH}/examples/common_components/protocol_examples_common")

# Firmware version "<component version>+g<commit>[.dirty]", e.g. 0.3.0+gc8ab726: the number from
# the component's idf_component.yml (bumped by hand), the commit from git; ".dirty" when tracked
# files differ from the commit. Without git: the number alone. -DPROJECT_VER=... overrides it.
if(NOT DEFINED PROJECT_VER)
    set(_nbl_root "${CMAKE_CURRENT_LIST_DIR}/../..")
    file(STRINGS "${_nbl_root}/components/netbird_lite/idf_component.yml" _nbl_v REGEX "^version:")
    string(REGEX REPLACE "^version:[ ]*\"?([^\"]*)\"?.*$" "\\1" PROJECT_VER "${_nbl_v}")
    find_package(Git QUIET)
    if(GIT_FOUND)
        execute_process(COMMAND "${GIT_EXECUTABLE}" -C "${_nbl_root}" rev-parse --short=7 HEAD
                        OUTPUT_VARIABLE _nbl_hash OUTPUT_STRIP_TRAILING_WHITESPACE
                        RESULT_VARIABLE _nbl_rc ERROR_QUIET)
        if(_nbl_rc EQUAL 0 AND _nbl_hash)
            string(APPEND PROJECT_VER "+g${_nbl_hash}")
            execute_process(COMMAND "${GIT_EXECUTABLE}" -C "${_nbl_root}" diff --quiet HEAD --
                            RESULT_VARIABLE _nbl_dirty ERROR_QUIET)
            if(NOT _nbl_dirty EQUAL 0)
                string(APPEND PROJECT_VER ".dirty")
            endif()
            # a commit or a change to the index configures again, so the version follows
            foreach(_f HEAD index)
                if(EXISTS "${_nbl_root}/.git/${_f}")
                    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_nbl_root}/.git/${_f}")
                endif()
            endforeach()
        endif()
    endif()
endif()

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(nbl_example)
