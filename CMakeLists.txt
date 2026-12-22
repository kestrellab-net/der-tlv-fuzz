cmake_minimum_required(VERSION 3.16)
project(der_tlv_fuzz LANGUAGES C CXX)

option(BUILD_LIBFUZZER "Build Clang libFuzzer harness target" OFF)
option(ENABLE_SANITIZERS "Enable ASan and UBSan flags" ON)

add_library(reference_decoder STATIC src/reference_decoder.c)
target_include_directories(reference_decoder PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
set_target_properties(reference_decoder PROPERTIES C_STANDARD 99 C_STANDARD_REQUIRED ON)
target_compile_options(reference_decoder PRIVATE -Wall -Wextra -Werror)

if(ENABLE_SANITIZERS AND NOT WIN32)
  target_compile_options(reference_decoder PRIVATE -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
  target_link_options(reference_decoder PUBLIC -fsanitize=address,undefined)
endif()

add_executable(test_decoder tests/test_decoder.cc)
target_link_libraries(test_decoder PRIVATE reference_decoder)
set_target_properties(test_decoder PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON)
target_compile_options(test_decoder PRIVATE -Wall -Wextra -Werror)
if(ENABLE_SANITIZERS AND NOT WIN32)
  target_compile_options(test_decoder PRIVATE -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
endif()

enable_testing()
add_test(NAME test_decoder COMMAND test_decoder)

if(BUILD_LIBFUZZER)
  # Instrument the reference decoder itself with fuzzer-no-link so libFuzzer tracks decoder edges
  add_library(reference_decoder_fuzz STATIC src/reference_decoder.c)
  target_include_directories(reference_decoder_fuzz PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
  set_target_properties(reference_decoder_fuzz PROPERTIES C_STANDARD 99 C_STANDARD_REQUIRED ON)
  target_compile_options(reference_decoder_fuzz PRIVATE -Wall -Wextra -Werror -fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)

  add_executable(der_tlv_fuzz src/der_tlv_fuzz.cc)
  target_link_libraries(der_tlv_fuzz PRIVATE reference_decoder_fuzz)
  set_target_properties(der_tlv_fuzz PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
  target_compile_options(der_tlv_fuzz PRIVATE -Wall -Wextra -Werror -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
  target_link_options(der_tlv_fuzz PRIVATE -fsanitize=fuzzer,address,undefined)
endif()
