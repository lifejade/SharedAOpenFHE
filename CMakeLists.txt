cmake_minimum_required(VERSION 3.16)
project(SharedAOpenFHE CXX)

set(CMAKE_CXX_STANDARD 17)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

# -DOpenFHE_DIR=<install>/lib/OpenFHE if not installed system-wide
find_package(OpenFHE CONFIG REQUIRED)

set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} ${OpenFHE_CXX_FLAGS}")
include_directories(${OPENMP_INCLUDES} ${OpenFHE_INCLUDE} ${OpenFHE_INCLUDE}/third-party/include
                    ${OpenFHE_INCLUDE}/core ${OpenFHE_INCLUDE}/pke ${OpenFHE_INCLUDE}/binfhe
                    ${CMAKE_SOURCE_DIR}/include)
link_directories(${OpenFHE_LIBDIR} ${OPENMP_LIBRARIES})

add_library(sharedA STATIC src/switcher.cpp src/naive_switcher.cpp src/recursive_switcher.cpp)
target_link_libraries(sharedA ${OpenFHE_SHARED_LIBRARIES})

add_executable(sharedA_main main.cpp)
target_link_libraries(sharedA_main sharedA ${OpenFHE_SHARED_LIBRARIES})
