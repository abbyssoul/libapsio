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
#pragma once
#ifndef APSIO_WORKERS_HPP
#define APSIO_WORKERS_HPP


namespace apsio {

/**
 * Something to do on another thread. Whoever passes it on needs no memory for that, as it can be linked into a list. So
 * that can not fail. It is in one list at a time, and has to live until it was run.
 */
struct Task {
	Task() noexcept = default;
	Task(Task const&) = delete;
	Task& operator= (Task const&) = delete;

	/// Do it. The task can be gone afterwards.
	virtual void run() noexcept = 0;

	Task*	next{nullptr};  //!< For the list that it is in

protected:
	~Task() = default;
};


/// Threads of the application that do tasks for a server, such as a pool with a list of tasks and a condition variable.
struct Executor {
	/**
	 * Run a task once, on any thread but that of the server, or at the latest before the executor ends. Any thread can
	 * call this. It must not wait for the task.
	 */
	virtual void execute(Task& task) noexcept = 0;

protected:
	~Executor() = default;
};


/**
 * Threads of the application that a server may use. The library starts none: the application decides how many there are,
 * and what else they do. Each of these is optional, and both can be the same. It is better if they are not: slow disks can
 * keep all threads for files waiting, and then nothing large is sent.
 *
 * Lifetime: they have to work until the server is gone, which waits for what they have begun.
 */
struct Workers {
	/**
	 * Wait for the content of files, if their driver supports it, @see kasofs::Filesystem::share, and to open, create,
	 * rename and remove them, @see kasofs::TreeFilesystem::prepare. Without these, a slow disk delays every session.
	 */
	Executor*	files{nullptr};

	/**
	 * Send large responses, and encrypt them. They never wait for a client, so there is no use for more of them than
	 * processors. Without these, the thread of the server sends everything, and small requests of others wait meanwhile.
	 * Only used on Linux.
	 */
	Executor*	sends{nullptr};
};

}  // end of namespace apsio
#endif  // APSIO_WORKERS_HPP
