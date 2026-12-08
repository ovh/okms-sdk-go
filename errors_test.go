// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this
// file except in compliance with the License. You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under
// the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF
// ANY KIND, either express or implied. See the License for the specific language
// governing permissions and limitations under the License.

package okms

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
)

func TestErrorParsing(t *testing.T) {
	testcases := []struct {
		code     ErrorCode
		major    Major
		minor    Minor
		category Category
	}{
		{16846849, MajorCCM, MinorGeneral, CategoryInternal},
		{16850946, MajorCCM, MinorGeneral, CategoryArgument},
		{16912385, MajorCCM, MinorCCMIAM, CategoryInternal},
		{16916481, MajorCCM, MinorCCMIAM, CategoryArgument},
		{16920577, MajorCCM, MinorCCMIAM, CategoryAuthentication},
		{16924673, MajorCCM, MinorCCMIAM, CategoryAuthorization},
		{16994305, MajorCCM, MinorCCMDomain, CategoryNotFound},
		{17043458, MajorCCM, MinorCCMDskManager, CategoryInternal},
		{17125377, MajorCCM, MinorCCMSecretManager, CategoryNotFound},
		{17174530, MajorCCM, MinorCCMMobManager, CategoryInternal},
		{17178625, MajorCCM, MinorCCMMobManager, CategoryArgument},
		{17190913, MajorCCM, MinorCCMMobManager, CategoryNotFound},

		{33624065, MajorSSM, MinorGeneral, CategoryInternal},
		{33628161, MajorSSM, MinorGeneral, CategoryArgument},

		{50401281, MajorREST, MinorGeneral, CategoryInternal},
		{50425858, MajorREST, MinorGeneral, CategoryUnavailable},
		{50405377, MajorREST, MinorGeneral, CategoryArgument},
		{50475011, MajorREST, MinorRESTAuthProvider, CategoryAuthentication},
		{50434049, MajorREST, MinorGeneral, CategoryTooManyRequest},
		{50438145, MajorREST, MinorGeneral, CategoryConflict},

		{100732929, MajorXLIB, MinorGeneral, CategoryInternal},
		{100798465, MajorXLIB, MinorXlibHttpHelper, CategoryInternal},
		{100864001, MajorXLIB, MinorXlibIamProvider, CategoryInternal},
		{100929537, MajorXLIB, MinorXlibCertProvider, CategoryInternal},
		{100954113, MajorXLIB, MinorXlibCertProvider, CategoryUnavailable},
	}

	for _, tc := range testcases {
		t.Run(strconv.Itoa(int(tc.code)), func(t *testing.T) {
			if tc.major != tc.code.Major() {
				t.Errorf("Invalid Major. Wants %d, got %d", tc.major, tc.code.Major())
			}
			if tc.minor != tc.code.Minor() {
				t.Errorf("Invalid Minor. Wants %d, got %d", tc.minor, tc.code.Minor())
			}
			if tc.category != tc.code.Category() {
				t.Errorf("Invalid category. Wants %d, got %d", tc.category, tc.code.Category())
			}
		})
	}
}

func TestErrorString(t *testing.T) {
	code := ErrorCode(16846849)
	if code.String() != "Code=16846849, System=CCM, Component=General, Category=Internal" {
		t.Errorf("Invalid string value")
	}
}

// TestCCMMinorMatchesCSharpLoggingComponents pins the CCM minor table to the
// values of the KMS CCM LoggingComponents enum.
func TestCCMMinorMatchesCSharpLoggingComponents(t *testing.T) {
	testcases := []struct {
		value byte
		m     Minor
		s     string
	}{
		{2, MinorCCMIAM, "IAM"},
		{3, MinorCCMDomain, "Domain"},
		{4, MinorCCMDskManager, "DSK Manager"},
		{5, MinorCCMSecretManager, "Secret Manager"},
		{6, MinorCCMMobManager, "MOB Manager"},
		{7, MinorCCMAdminProvider, "Admin Provider"},
		{8, MinorCCMAdminAuthProvider, "Admin Auth Provider"},
		{9, MinorCCMSsmProvider, "SSM Provider"},
		{10, MinorCCMUsageManager, "Usage Manager"},
	}

	for _, tc := range testcases {
		t.Run(tc.s, func(t *testing.T) {
			if Minor(tc.value) != tc.m {
				t.Errorf("Invalid Minor value. Wants %d, got %d", tc.value, tc.m)
			}
			if got := Minor(tc.value).StringFor(MajorCCM); got != tc.s {
				t.Errorf("Invalid Minor string. Wants %q, got %q", tc.s, got)
			}
		})
	}
	if MinorCCMUserAuthProvider != MinorCCMSsmProvider {
		t.Errorf("Deprecated MinorCCMUserAuthProvider must keep its former value 9, got %d", MinorCCMUserAuthProvider)
	}
	if got := Minor(11).StringFor(MajorCCM); got != "Unknown (11)" {
		t.Errorf("Invalid Minor string. Wants %q, got %q", "Unknown (11)", got)
	}
}

func TestErrorCodeStringUsageManager(t *testing.T) {
	newCode := func(major Major, minor Minor, category Category, app uint16) ErrorCode {
		return ErrorCode(uint32(major)<<24 | uint32(minor)<<16 | uint32(category)<<12 | uint32(app&0x0fff))
	}

	code := newCode(MajorCCM, MinorCCMUsageManager, CategoryConflict, 1)
	want := fmt.Sprintf("Code=%d, System=CCM, Component=Usage Manager, Category=Conflict", uint32(code))
	if code.String() != want {
		t.Errorf("Invalid string value. Wants %q, got %q", want, code.String())
	}

	ssm := newCode(MajorCCM, Minor(9), CategoryInternal, 1)
	if !strings.Contains(ssm.String(), "Component=SSM Provider") {
		t.Errorf("Invalid string value %q: wants Component=SSM Provider", ssm.String())
	}
}
