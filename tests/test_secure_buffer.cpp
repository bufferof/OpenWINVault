#include "test_support.hpp"
#include <type_traits>
#include <utility>

namespace tests
{
    void test_secure_buffer()
    {
        static_assert(!std::is_copy_constructible_v<Key> && !std::is_copy_assignable_v<Key>);
        static_assert(std::is_nothrow_move_constructible_v<Key> &&
                      std::is_nothrow_move_assignable_v<Key>);
        Key original;
        require(sodium_is_zero(original.data(), original.size()), "initialization");
        auto original_data = original.data();
        original_data[0] = 42;

        Key moved(std::move(original));
        Key destination;
        destination = std::move(moved);
        original.clear();
        require(!original.data() && !moved.size() && destination.data() == original_data &&
                    original_data[0] == 42,
                "ownership");

        destination.clear();
        require(sodium_is_zero(destination.data(), destination.size()), "clear");
    }
} // namespace tests
