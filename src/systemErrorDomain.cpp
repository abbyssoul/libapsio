/*
*  Copyright (C) 2020 Ivan Ryabov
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
#include "systemErrorDomain.hpp"
#include <solace/string.hpp>


#include <asio/error.hpp>

#include <new>  // std::bad_alloc
#include <system_error>


using namespace Solace;
using namespace apsio::impl;


namespace /*anonimous*/ {

/// Text of an error. It is empty if there is no memory for it: that may be the very error that is to be logged.
String
textOf(std::error_category const& category, int code) noexcept {
	try {
		auto const text = category.message(code);
		auto maybeString = makeString(text.data(), text.size());
		if (maybeString) {
			return maybeString.moveResult();
		}
	} catch (std::bad_alloc const&) {  // The code of the error has to do
	}

	return String{};
}


struct CategoryErrorDomain final : public ErrorDomain {
	explicit CategoryErrorDomain(std::error_category const& category) noexcept
		: _category{category}
	{}

	StringView name() const noexcept override { return _category.name(); }

	String message(int code) const noexcept override { return textOf(_category, code); }

private:
	std::error_category const& _category;
};


CategoryErrorDomain systemErrorDomain{std::system_category()};
CategoryErrorDomain genericErrorDomain{std::generic_category()};
CategoryErrorDomain asioErrorDomain{asio::system_category()};


auto const rego_generic = registerErrorDomain(kGenericErrorCatergory, genericErrorDomain);
auto const rego_system = registerErrorDomain(kSystemErrorCatergory, systemErrorDomain);
auto const rego_asio = registerErrorDomain(kAsioSystemErrorCatergory, asioErrorDomain);

}  // namespace


Error
apsio::impl::makeSystemError(std::error_code const& ec) noexcept {
    if (&ec.category() == &std::system_category())
		return Error{kSystemErrorCatergory, ec.value()};

    if (&ec.category() == &std::generic_category())
		return Error{kGenericErrorCatergory, ec.value()};

    if (&ec.category() == &asio::system_category())
		return Error{kAsioSystemErrorCatergory, ec.value()};

	return Error{kCustomErrorCatergory, ec.value()};
}
