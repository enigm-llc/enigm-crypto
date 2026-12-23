/*
 * EC-PQAI version 1: C interface of the core.
 *
 * One call runs one operation. Arguments and results are lists of byte
 * strings, each preceded by its length as a 32-bit big-endian integer.
 * Numbers are eight bytes, big-endian; a flag is one byte, 0 or 1; a list is
 * such a framed list inside one field. The arguments and results of each
 * operation are described in docs/MESSAGING-API.md.
 *
 * A session may be shared between threads; calls on one session run one at a
 * time.
 */

#ifndef ECPQAI_H
#define ECPQAI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ecpqai_session ecpqai_session;

/* Status of a call. */
#define ECPQAI_OK 0
#define ECPQAI_INPUT 1        /* a length or a field is outside what is allowed */
#define ECPQAI_REJECTED 2     /* authentication failed */
#define ECPQAI_KEY_MISMATCH 3 /* a private key does not match its public key */
#define ECPQAI_WAITING 4      /* cannot be processed yet; kept, try again later */
#define ECPQAI_STATE 5        /* not allowed in the current state */
#define ECPQAI_STORAGE 6      /* the store could not be read or written */
#define ECPQAI_UNSUPPORTED 7  /* the processor has no AES instructions */
#define ECPQAI_FAILED (-1)    /* a null pointer, or a fault inside the core */

/* Operations. */
#define ECPQAI_OP_IDENTITY_KEY_ID 1
#define ECPQAI_OP_VERIFY_SIGNATURE 2
#define ECPQAI_OP_VERIFICATION_CODE 3
#define ECPQAI_OP_POLICY_ACCEPT 4
#define ECPQAI_OP_CHECKPOINT_VERIFY 5
#define ECPQAI_OP_DEVICE_LIST_VERIFY 6
#define ECPQAI_OP_IDENTITY_PUBLIC_KEY 7
#define ECPQAI_OP_SIGN 8
#define ECPQAI_OP_SETUP_KEY_CREATE 9
#define ECPQAI_OP_ENVELOPE_SEAL 10
#define ECPQAI_OP_ENVELOPE_SENDER 11
#define ECPQAI_OP_ENVELOPE_OPEN 12
#define ECPQAI_OP_LOG_HASHES 20
#define ECPQAI_OP_LOG_LEAF 21
#define ECPQAI_OP_LOG_TREE_ROOT 22
#define ECPQAI_OP_LOG_INCLUSION_PROOF 23
#define ECPQAI_OP_LOG_CONSISTENCY_PROOF 24
#define ECPQAI_OP_LOG_MAP_ROOT 25
#define ECPQAI_OP_LOG_MAP_PROOF 26
#define ECPQAI_OP_LOG_SIGN_CHECKPOINT 27
#define ECPQAI_OP_LOG_WITNESS_ANSWER 28
#define ECPQAI_OP_ACCOUNT_PROOF_VERIFY 29
#define ECPQAI_OP_ROOT_PUBLIC_KEY 30
#define ECPQAI_OP_ROOT_SIGN_POLICY 31
#define ECPQAI_OP_POLICY_ENCODE 32
#define ECPQAI_OP_POLICY_ASSEMBLE 33
#define ECPQAI_OP_PUBLISHED_KEY_VERIFY 34
#define ECPQAI_OP_OBJECT_INSPECT 35
#define ECPQAI_OP_LOG_NODE_HASH 36
#define ECPQAI_OP_LOG_MAP_NODE 37
#define ECPQAI_OP_MEMBERSHIP_INSPECT 38
#define ECPQAI_OP_CREATE 100
#define ECPQAI_OP_JOIN 101
#define ECPQAI_OP_OPEN 102
#define ECPQAI_OP_CLOSE 103
#define ECPQAI_OP_STATE 104
#define ECPQAI_OP_MAINTENANCE 110
#define ECPQAI_OP_ACCEPT_POLICY 111
#define ECPQAI_OP_ACCEPT_CHECKPOINT 112
#define ECPQAI_OP_ACCEPT_LIST 113
#define ECPQAI_OP_ACCEPT_KEYS 114
#define ECPQAI_OP_RECIPIENTS 115
#define ECPQAI_OP_PREPARE_SESSION 116
#define ECPQAI_OP_SEND 117
#define ECPQAI_OP_SEND_REMAINING 118
#define ECPQAI_OP_ACCEPTED 119
#define ECPQAI_OP_RECEIVE 120
#define ECPQAI_OP_RECEIVE_DETACHED 121
#define ECPQAI_OP_RETRY 122
#define ECPQAI_OP_READ 123
#define ECPQAI_OP_READ_HISTORY 124
#define ECPQAI_OP_LATE_CAPSULE 125
#define ECPQAI_OP_FORGET 126
#define ECPQAI_OP_RECEIVE_DELETED 127
#define ECPQAI_OP_WAITING_SESSIONS 128
#define ECPQAI_OP_RETRY_DETACHED 129
#define ECPQAI_OP_LINK_CODE 130
#define ECPQAI_OP_LINK_OFFER 131
#define ECPQAI_OP_LINK_ACCEPT 132
#define ECPQAI_OP_LINK_DIGITS 133
#define ECPQAI_OP_LINK_FINISH 134
#define ECPQAI_OP_REMOVE_DEVICE 135
#define ECPQAI_OP_ROTATE_HISTORY 140
#define ECPQAI_OP_CONFIRM_HISTORY 141
#define ECPQAI_OP_VERIFICATION 142
#define ECPQAI_OP_VERIFY_SCANNED 143
#define ECPQAI_OP_SET_VERIFIED 144
#define ECPQAI_OP_IS_VERIFIED 145
#define ECPQAI_OP_EXPORT_VERIFIED 146
#define ECPQAI_OP_IMPORT_VERIFIED 147
#define ECPQAI_OP_ALERTED 150
#define ECPQAI_OP_CLEAR_ALERT 151
#define ECPQAI_OP_RECOVER_FROM_RESTORE 152
#define ECPQAI_OP_CHECK_OWN_ACCOUNT 153
#define ECPQAI_OP_ASK_FOR_SESSION 154
#define ECPQAI_OP_EMPTY_ACCOUNT 155
#define ECPQAI_OP_ACCOUNT_EMPTIED 156
#define ECPQAI_OP_PROVE_DEVICE 157
#define ECPQAI_OP_FILE_ENCRYPT 160
#define ECPQAI_OP_FILE_DECRYPT 161
#define ECPQAI_OP_MEMBERSHIP_SIGN 170
#define ECPQAI_OP_MEMBERSHIP_ACCEPT 171
#define ECPQAI_OP_MEMBERSHIP 172
#define ECPQAI_OP_MEMBERSHIP_OBSERVE 173
#define ECPQAI_OP_MEMBERSHIP_FORGET 174

ecpqai_session *ecpqai_session_new(void);
void ecpqai_session_free(ecpqai_session *session);

/*
 * On ECPQAI_OK, *output and *output_length hold the result; release it with
 * ecpqai_buffer_free, which also erases it. On any other status they are
 * null and zero.
 *
 * Call it from a thread with a stack of 2 MB or more. The algorithms use up
 * to 1 MB of it in an optimised build, and a region of 1.25 MB is erased after
 * an operation outside the public list.
 */
int32_t ecpqai_call(ecpqai_session *session, uint16_t operation,
                    const uint8_t *input, size_t input_length,
                    uint8_t **output, size_t *output_length);

void ecpqai_buffer_free(uint8_t *buffer, size_t length);

#ifdef __cplusplus
}
#endif

#endif
