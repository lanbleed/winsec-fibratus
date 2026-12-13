/*
 * Copyright 2020-2021 by Nedim Sabic Sabic
 * https://www.fibratus.io
 * All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package types

// Visitor is the type definition for the function that is
// invoked on each ancestor visit walk.
type Visitor func(*PS)

// Walk recursively visits all ancestors of the given process
// and invokes the visitor function on each parent process.
func Walk(v Visitor, ps *PS) {
	if ps == nil {
		return
	}
	parent := ps.GetParent()
	if parent == nil {
		return
	}
	v(parent)
	Walk(v, parent)
}

// Locked single-field reads. The snapshotter rewrites Parent and Exe of a
// process that is already published (enrichment, image load) under the
// process lock, so readers on other goroutines take the read lock. Each helper
// holds it for one read only; never call them while holding the lock of the
// same process (sync.RWMutex is not reentrant).

// GetParent returns the parent process under the read lock.
func (ps *PS) GetParent() *PS {
	ps.RLock()
	defer ps.RUnlock()
	return ps.Parent
}

// GetExe returns the executable path under the read lock.
func (ps *PS) GetExe() string {
	ps.RLock()
	defer ps.RUnlock()
	return ps.Exe
}
