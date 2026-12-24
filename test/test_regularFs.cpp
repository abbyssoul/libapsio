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
/*******************************************************************************
 * apsio Unit Test Suit
 *	@file test/test_regularFs.cpp
 *	@brief		Test suit for the driver of the mock-9p example, with real files
 ******************************************************************************/
#include "regularFs.hpp"    // Class being tested.
#include "hostUser.hpp"
#include "tempDirectory.hpp"

#include <gtest/gtest.h>

#include <fstream>

using namespace Solace;


namespace /*anonymous*/ {

struct TestRegularFS : public ::testing::Test {

	void SetUp() override {
		std::ofstream{path} << "0123456789";

		auto const maybeFsId = vfs.registerFilesystem<RegularFS>();
		ASSERT_TRUE(maybeFsId.isOk());
		auto const maybeId = vfs.mknode(vfs.rootId(), "file", *maybeFsId, 0, owner);
		ASSERT_TRUE(maybeId.isOk());
		id = *maybeId;

		auto node = *vfs.nodeById(id);
		ASSERT_TRUE(static_cast<RegularFS*>(*vfs.findFs(*maybeFsId))->bind(path, node).isOk());
		ASSERT_TRUE(vfs.updateNode(id, node).isOk());
	}

	TempDirectory		directory;
	std::string			path{directory.file("file")};
	kasofs::User		owner{currentIds()};
	kasofs::Vfs			vfs{owner, kasofs::FilePermissions{0777}};
	kasofs::INode::Id	id{0, 0};
};

}  // anonymous namespace


TEST_F(TestRegularFS, readsAtOffset) {
	EXPECT_EQ(10U, (*vfs.nodeById(id)).dataSize);

	auto maybeFile = vfs.open(owner, id, kasofs::Permissions::READ);
	ASSERT_TRUE(maybeFile.isOk());
	auto& file = *maybeFile;

	char buffer[4];
	for (auto const offset : {6U, 2U}) {  // Forwards, and back again
		ASSERT_TRUE(file.seekRead(offset, kasofs::Filesystem::SeekDirection::FromStart).isOk());
		auto const maybeRead = file.read(wrapMemory(buffer));
		ASSERT_TRUE(maybeRead.isOk());
		EXPECT_EQ(4U, *maybeRead);
		EXPECT_EQ(static_cast<char>('0' + offset), buffer[0]);
	}

	// Past the end there is nothing to read
	ASSERT_TRUE(file.seekRead(100, kasofs::Filesystem::SeekDirection::FromStart).isOk());
	auto const maybeEnd = file.read(wrapMemory(buffer));
	ASSERT_TRUE(maybeEnd.isOk());
	EXPECT_EQ(0U, *maybeEnd);
}

TEST_F(TestRegularFS, isReadOnly) {
	EXPECT_EQ(0U, (*vfs.nodeById(id)).permissions.value & 0222);
	EXPECT_TRUE(vfs.open(owner, id, kasofs::Permissions::WRITE).isError());

	// Even if the node is made to look writable
	auto node = *vfs.nodeById(id);
	node.permissions = kasofs::FilePermissions{0666};
	ASSERT_TRUE(vfs.updateNode(id, node).isOk());
	EXPECT_TRUE(vfs.open(owner, id, kasofs::Permissions::WRITE).isError());
	EXPECT_EQ(10U, std::filesystem::file_size(path));
}

TEST_F(TestRegularFS, bindingMissingFileFails) {
	RegularFS fs;
	auto maybeNode = fs.createNode(0, owner, kasofs::FilePermissions{0444});
	ASSERT_TRUE(maybeNode.isOk());
	EXPECT_TRUE(fs.bind(directory.file("missing"), *maybeNode).isError());
}
