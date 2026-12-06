set(srcs "main.c" "app_hw.c" "app_net_test.c"
         "app_tls_test.c" "app_quic_test.c" "app_session.c" "app_moqt.c" "app_signal.c" "app_call.c"
         "app_voice.c" "app_identity.c" "app_button.c" "app_leds.c" "app_update.c"
         "app_settings.c" "app_status.c" "app_test.c" "app_bell.c" "app_console.c" "app_discovery.c"
         "app_media.c" "app_director.c" "dir_answer.c" "app_keepalive.c"
         # Camera and display are found at start: their code is always
         # in, and stays idle without them; app_headless.c takes the status
         # to the log without a display.
         "app_camera.c" "app_video.c"
         "app_debug_overlay.c" "app_ui.c" "app_desk_video.c" "logo_portalis.c" "sym_speak.c"
         "app_backlight.c" "app_headless.c")

idf_component_register(SRCS "${srcs}"
                       PRIV_INCLUDE_DIRS .)

# The issuer's certificate, built in: every server must chain to it.
# Not in the repository: tools/factory/issuer.sh copies it from the local
# Docker's devtest-data volume.
idf_build_get_property(project_dir PROJECT_DIR)
set(issuer "${project_dir}/local/issuer.der")
if(NOT EXISTS "${issuer}")
    message(FATAL_ERROR "${issuer} missing: run tools/factory/issuer.sh")
endif()
target_add_binary_data(${COMPONENT_LIB} "${issuer}" BINARY)
