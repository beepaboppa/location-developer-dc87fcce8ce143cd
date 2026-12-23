#include <stdint.h>
typedef struct PairableHostCancel PairableHostCancel;
typedef struct RpPairingFileHandle RpPairingFileHandle;
typedef struct RpPairingPeerDeviceC RpPairingPeerDeviceC;
typedef struct { int32_t code; int32_t sub_code; const char *message; } IdeviceFfiError;
PairableHostCancel *pairable_host_cancel_new(void);
void pairable_host_cancel_signal(const PairableHostCancel *);
void pairable_host_cancel_free(PairableHostCancel *);
IdeviceFfiError *pairable_host_accept(const char *, const char *, uint16_t, void (*)(const char *, void *), void *, const PairableHostCancel *, uint8_t *, RpPairingPeerDeviceC **, RpPairingFileHandle **);
IdeviceFfiError *rp_pairing_file_write(RpPairingFileHandle *, const char *);
IdeviceFfiError *rp_pairing_file_read(const char *, RpPairingFileHandle **);
void rp_pairing_file_free(RpPairingFileHandle *);
void idevice_error_free(IdeviceFfiError *);

int32_t idevice_init_logger(int32_t, int32_t, char *);
#include <stdbool.h>
#include <stddef.h>
#include <sys/socket.h>
typedef struct PairableHostHandle PairableHostHandle;
typedef struct AdapterHandle AdapterHandle;
typedef struct RsdHandshakeHandle RsdHandshakeHandle;
typedef struct RemoteServerHandle RemoteServerHandle;
typedef struct LocationSimulationHandle LocationSimulationHandle;
typedef struct LocationSimulationServiceHandle LocationSimulationServiceHandle;
typedef struct IdeviceProviderHandle IdeviceProviderHandle;
typedef struct IdevicePairingFile IdevicePairingFile;
typedef const char *(*PinInput)(void *);
IdeviceFfiError *pairable_host_prepare(const char *,const char *,bool,PairableHostHandle **,char **,uint8_t **,size_t *,uint8_t *);
IdeviceFfiError *pairable_host_accept_fd(PairableHostHandle *,int32_t,void (*)(const char *,void *),void *,RpPairingPeerDeviceC **,RpPairingFileHandle **);
void pairable_host_free(PairableHostHandle *);
void idevice_string_free(char *);
void idevice_data_free(uint8_t *,size_t);
void idevice_set_global_timeout(uint64_t);
IdeviceFfiError *tunnel_create_rppairing(const struct sockaddr *,socklen_t,const char *,RpPairingFileHandle *,PinInput,void *,AdapterHandle **,RsdHandshakeHandle **);
IdeviceFfiError *tunnel_create_remotexpc(const struct sockaddr *,socklen_t,const char *,RpPairingFileHandle *,PinInput,void *,AdapterHandle **,RsdHandshakeHandle **);
IdeviceFfiError *tunnel_create_usb(IdeviceProviderHandle *,AdapterHandle **,RsdHandshakeHandle **);
void adapter_free(AdapterHandle *);
void rsd_handshake_free(RsdHandshakeHandle *);
IdeviceFfiError *remote_server_connect_rsd(AdapterHandle *,RsdHandshakeHandle *,RemoteServerHandle **);
void remote_server_free(RemoteServerHandle *);
IdeviceFfiError *location_simulation_new(RemoteServerHandle *,LocationSimulationHandle **);
IdeviceFfiError *location_simulation_set(LocationSimulationHandle *,double,double);
IdeviceFfiError *location_simulation_clear(LocationSimulationHandle *);
void location_simulation_free(LocationSimulationHandle *);
IdeviceFfiError *idevice_pairing_file_read(const char *,IdevicePairingFile **);
void idevice_pairing_file_free(IdevicePairingFile *);
IdeviceFfiError *idevice_tcp_provider_new(const struct sockaddr *,IdevicePairingFile *,const char *,IdeviceProviderHandle **);
void idevice_provider_free(IdeviceProviderHandle *);
IdeviceFfiError *lockdown_location_simulation_connect(IdeviceProviderHandle *,LocationSimulationServiceHandle **);
IdeviceFfiError *lockdown_location_simulation_set(LocationSimulationServiceHandle *,const char *,const char *);
IdeviceFfiError *lockdown_location_simulation_clear(LocationSimulationServiceHandle *);
void lockdown_location_simulation_free(LocationSimulationServiceHandle *);
int diag_listen(uint16_t *port);
int diag_accept(int listener);
bool diag_is_local(const struct sockaddr *addr, socklen_t length);
