#include <atomic>
#include <cstdio>
#include <cstdint>
#define COMPRESSED_POINTER_FIELD(T, f) T f;
#define WSR_COMPRESSED_POINTER_FIELD(T, f) T f;
#define VISIT_FROM(x)
#define VISIT_TO(x)
#define RAW_HEAP_OBJECT_IMPLEMENTATION(T)
#define ONLY_IN_PRECOMPILED(x)
template <typename T, int offset, int size> struct BitField {
  T Read() const { return 0; }
};
template <typename T, int offset, int size> struct BitField2 {};
struct AtomicBitFieldContainer { uint32_t v; };

struct UntaggedObject { uint64_t tags_; };
struct UntaggedInstance : UntaggedObject {};
struct UntaggedAbstractType : UntaggedInstance {
  std::atomic<uint64_t> type_test_stub_entry_point_;
  AtomicBitFieldContainer flags_;
  uint32_t padding_;
  COMPRESSED_POINTER_FIELD(uint32_t, type_test_stub)
  COMPRESSED_POINTER_FIELD(uint32_t, hash)
};
struct UntaggedFunctionType : UntaggedAbstractType {
  COMPRESSED_POINTER_FIELD(uint32_t, type_parameters)
  COMPRESSED_POINTER_FIELD(uint32_t, result_type)
  COMPRESSED_POINTER_FIELD(uint32_t, parameter_types)
  COMPRESSED_POINTER_FIELD(uint32_t, named_parameter_names)
  AtomicBitFieldContainer packed_parameter_counts_;
  AtomicBitFieldContainer packed_type_parameter_counts_;
};
int main(){
  printf("tags_        %zu\n", offsetof(UntaggedObject, tags_));
  printf("entry_point  %zu\n", offsetof(UntaggedAbstractType, type_test_stub_entry_point_));
  printf("flags_       %zu\n", offsetof(UntaggedAbstractType, flags_));
  printf("padding_     %zu\n", offsetof(UntaggedAbstractType, padding_));
  printf("type_test_stub %zu\n", offsetof(UntaggedAbstractType, type_test_stub));
  printf("hash         %zu\n", offsetof(UntaggedAbstractType, hash));
  printf("--- UntaggedFunctionType ---\n");
  printf("type_parameters    %zu\n", offsetof(UntaggedFunctionType, type_parameters));
  printf("result_type        %zu\n", offsetof(UntaggedFunctionType, result_type));
  printf("parameter_types    %zu\n", offsetof(UntaggedFunctionType, parameter_types));
  printf("named_param_names  %zu\n", offsetof(UntaggedFunctionType, named_parameter_names));
  printf("packed_param_cts   %zu\n", offsetof(UntaggedFunctionType, packed_parameter_counts_));
  printf("packed_type_cts    %zu\n", offsetof(UntaggedFunctionType, packed_type_parameter_counts_));
  printf("sizeof = %zu\n", sizeof(UntaggedFunctionType));
}
