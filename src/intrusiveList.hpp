/*
*  Copyright (C) 2026 Ivan Ryabov
*
*  Licensed under the Apache License, Version 2.0 (the "License");
*  you may not use this file except in compliance with the License.
*  You may obtain a copy of the License at
*
*      http://www.apache.org/licenses/LICENSE-2.0
*
*  Unless required by applicable law or agreed to in writing, software
*  distributed under the License is distributed on an "AS IS" BASIS,
*  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
*  See the License for the specific language governing permissions and
*  limitations under the License.
*/
/*******************************************************************************
 * libapsio: lists whose links are part of what they hold, so that to join one takes no memory and can not fail
 *	@file		src/intrusiveList.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_INTRUSIVELIST_HPP
#define APSIO_SRC_INTRUSIVELIST_HPP

#include <cstddef>


namespace apsio::impl {

/// A place in a list. It leaves the list when it is destroyed.
struct ListLink {
	ListLink() noexcept = default;
	~ListLink() { unlink(); }

	ListLink(ListLink const&) = delete;
	ListLink& operator= (ListLink const&) = delete;

	bool isLinked() const noexcept { return next != this; }

	void unlink() noexcept {
		previous->next = next;
		next->previous = previous;
		next = previous = this;
	}

	void insertBefore(ListLink& other) noexcept {
		previous = other.previous;
		next = &other;
		previous->next = this;
		other.previous = this;
	}

	ListLink*	previous{this};
	ListLink*	next{this};
};


/// Base class of what can be in a list. The tag tells its lists apart, as it can be in one of each kind.
template <typename Tag>
struct ListHook : public ListLink {};


/// Items in the order in which they came. It does not own them. To add, find the first, and remove takes the same time
/// for any number.
template <typename T, typename Tag>
struct IntrusiveList {
	bool empty() const noexcept { return !_head.isLinked(); }

	T* front() noexcept { return itemAt(_head.next); }

	T* back() noexcept { return itemAt(_head.previous); }

	/// The one after an item of this list, or nullptr.
	T* after(T& item) noexcept { return itemAt(hookOf(item).next); }

	void push(T& item) noexcept { hookOf(item).insertBefore(_head); }

	T* pop() noexcept {
		auto* const first = front();
		if (first) {
			remove(*first);
		}
		return first;
	}

	static void remove(T& item) noexcept { hookOf(item).unlink(); }

	static bool contains(T const& item) noexcept { return static_cast<ListHook<Tag> const&>(item).isLinked(); }

	/// Take all items of another list, after those that are here.
	void take(IntrusiveList& other) noexcept {
		if (other.empty()) {
			return;
		}

		auto* const first = other._head.next;
		auto* const last = other._head.previous;
		other._head.next = other._head.previous = &other._head;
		first->previous = _head.previous;
		_head.previous->next = first;
		last->next = &_head;
		_head.previous = last;
	}

private:
	static ListLink& hookOf(T& item) noexcept { return static_cast<ListHook<Tag>&>(item); }

	T* itemAt(ListLink* link) noexcept {
		return link == &_head ? nullptr : static_cast<T*>(static_cast<ListHook<Tag>*>(link));
	}

	ListLink _head{};
};

}  // namespace apsio::impl
#endif  // APSIO_SRC_INTRUSIVELIST_HPP
