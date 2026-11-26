#ifndef PLUME_BRIDGE_H
#define PLUME_BRIDGE_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

char *plume_session_create(const char *configuration_path, const char *temporary_path);
char *plume_session_restore(const char *configuration_path, const char *temporary_path, const char *adsid, const char *token);
char *plume_session_login(uint64_t handle, const char *email, const char *password);
char *plume_session_send_device_2fa(uint64_t handle);
char *plume_session_send_sms_2fa(uint64_t handle, uint32_t phone_id);
char *plume_session_verify_device_2fa(uint64_t handle, const char *code);
char *plume_session_verify_sms_2fa(uint64_t handle, const char *code);
char *plume_session_finish_login(uint64_t handle);
char *plume_session_list_teams(uint64_t handle);
// cached_p12_base64 is the team's saved certificate, or NULL when there is none.
char *plume_session_create_certificate(uint64_t handle, const char *team_id, const char *cached_p12_base64, bool allow_certificate_reset);
char *plume_session_provision(uint64_t handle, const char *app_path, const char *team_id, const char *device_udid, const char *device_name);
char *plume_session_sign(const char *app_path, const char *p12_base64);
void plume_session_free(uint64_t handle);
void plume_string_free(char *value);

#ifdef __cplusplus
}
#endif

#endif
