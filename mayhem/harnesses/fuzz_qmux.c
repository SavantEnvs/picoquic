/* QMux (QUIC frames over a TCP byte stream, picoquic/qmux.c) receive path: record-size varints,
 * record reassembly across reads, picoqmux_decode_frames, the QX_TRANSPORT_PARAMETERS frame
 * (transport extensions, mode 2) and QX_PING, as sockloop delivers bytes read from a QMux socket.
 *
 * Input: first byte bit 0 = client mode (1) or server (0); then [2-byte big-endian length][chunk]
 * records, each one TCP read. The connection is cleartext: the TLS mode (picoqmux_incoming_data)
 * only decrypts and hands the plaintext to the same record parser. Each chunk is an exact-size
 * heap copy, so ASan reports any read past it. */
#include "fuzz_common.h"
#include "picoqmux.h"

#define FUZZ_MAX_READS 16

int LLVMFuzzerInitialize(int* argc, char*** argv)
{
    (void)argc; (void)argv;
    debug_printf_suspend();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    uint64_t simulated_time = 1000000;
    uint8_t send_buffer[PICOQUIC_MAX_PACKET_SIZE];
    picoquic_quic_t* quic;
    picoquic_cnx_t* cnx;
    int client_mode;

    if (size < 3) {
        return -1;
    }
    client_mode = data[0] & 1;
    data++;
    size--;

    quic = picoqmux_create(8, NULL, NULL, NULL, "qmux", fuzz_stream_cb, NULL, NULL,
        simulated_time, &simulated_time, NULL, NULL, 0);
    if (quic == NULL) {
        return -1;
    }
    cnx = picoqmux_create_qmux_cnx(quic, simulated_time, client_mode, 1, "test.example.com", "qmux", NULL);
    if (cnx != NULL) {
        size_t send_length = 0;
        int ret = 0;

        /* The local side sends its transport parameters first, as on a real socket. */
        (void)picoqmux_prepare_packets(cnx, simulated_time, send_buffer, sizeof(send_buffer), &send_length);
        for (int i = 0; ret == 0 && i < FUZZ_MAX_READS && size >= 2; i++) {
            size_t length = ((size_t)data[0] << 8) | data[1];
            uint8_t* chunk;

            data += 2;
            size -= 2;
            if (length > size) {
                length = size;
            }
            chunk = (uint8_t*)malloc(length > 0 ? length : 1);
            if (chunk == NULL) {
                break;
            }
            memcpy(chunk, data, length);
            data += length;
            size -= length;
            simulated_time += 1000;
            ret = picoqmux_incoming_packets(cnx, simulated_time, chunk, length, 0);
            free(chunk);
            if (ret == 0) {
                send_length = 0;
                (void)picoqmux_prepare_packets(cnx, simulated_time, send_buffer, sizeof(send_buffer), &send_length);
            }
        }
    }
    picoquic_free(quic);
    return 0;
}
