find_package(Qt6 6.4 REQUIRED COMPONENTS Widgets Concurrent)

set(CMAKE_AUTOMOC ON)

set(AGK_GUI_SOURCES
    src/main.cpp
    src/mainwindow.cpp src/mainwindow.h
    src/pages.cpp src/pages.h
    src/models.cpp src/models.h
    src/widgets.cpp src/widgets.h
    src/capture.cpp src/capture.h
    src/theme.cpp src/theme.h
)

if(WIN32)
    list(APPEND AGK_GUI_SOURCES resources/agkalkan.rc)
endif()

qt_add_executable(AgKalkan WIN32 ${AGK_GUI_SOURCES})
target_link_libraries(AgKalkan PRIVATE agkalkan_core Qt6::Widgets Qt6::Concurrent)
set_target_properties(AgKalkan PROPERTIES OUTPUT_NAME "AgKalkan")

install(TARGETS AgKalkan agkalkan-cli RUNTIME DESTINATION .)

# Windows: Qt DLL'lerini derleme klasörüne kopyala ki exe Visual Studio'dan doğrudan çalışsın.
if(WIN32)
    set(_qtbin "${QT6_INSTALL_PREFIX}/${QT6_INSTALL_BINS}")
    if(TARGET Qt6::qmake)
        get_target_property(_qmake Qt6::qmake IMPORTED_LOCATION)
        get_filename_component(_qmakebin "${_qmake}" DIRECTORY)
        list(APPEND _qtbin "${_qmakebin}")
    endif()
    find_program(AGK_WINDEPLOYQT windeployqt HINTS ${_qtbin})
    if(AGK_WINDEPLOYQT)
        add_custom_command(TARGET AgKalkan POST_BUILD
            COMMAND "${AGK_WINDEPLOYQT}" $<IF:$<CONFIG:Debug>,--debug,--release> --no-translations
                    --no-opengl-sw --verbose 0 "$<TARGET_FILE:AgKalkan>"
            COMMENT "windeployqt: Qt bağımlılıkları kopyalanıyor")
    endif()
endif()
