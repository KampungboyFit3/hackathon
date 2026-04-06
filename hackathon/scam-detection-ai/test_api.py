"""
Test script to validate all API endpoints
Run this to test the system end-to-end
"""

import requests
import json
from typing import Dict

API_BASE = "http://localhost:8000"

class APITester:
    """Test all API endpoints"""
    
    def __init__(self, base_url: str = API_BASE):
        self.base_url = base_url
        self.analysis_ids = []
    
    def test_health(self) -> bool:
        """Test health endpoint"""
        print("\n" + "="*60)
        print("TEST: Health Check")
        print("="*60)
        
        try:
            response = requests.get(f"{self.base_url}/health")
            print(f"Status: {response.status_code}")
            print(f"Response: {json.dumps(response.json(), indent=2)}")
            return response.status_code == 200
        except Exception as e:
            print(f"❌ Error: {e}")
            return False
    
    def test_message_analysis(self) -> bool:
        """Test message analysis endpoint"""
        print("\n" + "="*60)
        print("TEST: Analyze Message (SMS/Chat)")
        print("="*60)
        
        test_data = {
            "text": "URGENT! Your Amazon account has been suspended. Click here immediately to verify your password and update your credit card information. Limited time!",
            "sender": "security@amazon-verify.com",
            "brand": "Amazon",
            "url": "http://amaz0n-secure.com/verify",
            "channel": "sms"
        }
        
        print(f"Input: {test_data['text'][:80]}...")
        
        try:
            response = requests.post(
                f"{self.base_url}/analyze/message",
                json=test_data
            )
            result = response.json()
            print(f"Status: {response.status_code}")
            print(f"Risk Score: {result.get('overall_score')}/100")
            print(f"Verdict: {result.get('verdict')}")
            print(f"Action: {result.get('action')}")
            
            if response.status_code == 200:
                self.analysis_ids.append(result['analysis_id'])
                print(f"Analysis ID: {result['analysis_id']}")
            
            return response.status_code == 200
        except Exception as e:
            print(f"❌ Error: {e}")
            return False
    
    def test_email_analysis(self) -> bool:
        """Test email analysis endpoint"""
        print("\n" + "="*60)
        print("TEST: Analyze Email")
        print("="*60)
        
        test_data = {
            "subject": "Urgent: Verify Your PayPal Account",
            "body": "Your PayPal account will be closed in 24 hours if you do not verify your information. Please confirm your password and card details immediately: http://paypa1.com/verify",
            "sender": "security@paypa1.com",
            "spf_pass": False,
            "dkim_pass": False,
            "dmarc_pass": False
        }
        
        print(f"Subject: {test_data['subject']}")
        
        try:
            response = requests.post(
                f"{self.base_url}/analyze/email",
                json=test_data
            )
            result = response.json()
            print(f"Status: {response.status_code}")
            print(f"Risk Score: {result.get('overall_score')}/100")
            print(f"Verdict: {result.get('verdict')}")
            
            if response.status_code == 200:
                self.analysis_ids.append(result['analysis_id'])
                print(f"Analysis ID: {result['analysis_id']}")
            
            return response.status_code == 200
        except Exception as e:
            print(f"❌ Error: {e}")
            return False
    
    def test_url_analysis(self) -> bool:
        """Test URL analysis endpoint"""
        print("\n" + "="*60)
        print("TEST: Analyze URL")
        print("="*60)
        
        test_data = {
            "url": "http://suspicious-domain-1234.xyz/bank/login",
            "referrer": "email",
            "context": "Found in phishing email"
        }
        
        print(f"URL: {test_data['url']}")
        
        try:
            response = requests.post(
                f"{self.base_url}/analyze/url",
                json=test_data
            )
            result = response.json()
            print(f"Status: {response.status_code}")
            print(f"Risk Score: {result.get('overall_score')}/100")
            print(f"Verdict: {result.get('verdict')}")
            
            if response.status_code == 200:
                self.analysis_ids.append(result['analysis_id'])
                print(f"Analysis ID: {result['analysis_id']}")
            
            return response.status_code == 200
        except Exception as e:
            print(f"❌ Error: {e}")
            return False
    
    def test_legitimate_message(self) -> bool:
        """Test analysis of legitimate message"""
        print("\n" + "="*60)
        print("TEST: Analyze Legitimate Message")
        print("="*60)
        
        test_data = {
            "text": "Your package has been delivered. Thank you for your order.",
            "sender": "orders@amazon.com",
            "brand": "Amazon"
        }
        
        print(f"Input: {test_data['text']}")
        
        try:
            response = requests.post(
                f"{self.base_url}/analyze/message",
                json=test_data
            )
            result = response.json()
            print(f"Status: {response.status_code}")
            print(f"Risk Score: {result.get('overall_score')}/100")
            print(f"Verdict: {result.get('verdict')}")
            
            if response.status_code == 200:
                self.analysis_ids.append(result['analysis_id'])
            
            return response.status_code == 200
        except Exception as e:
            print(f"❌ Error: {e}")
            return False
    
    def test_report_retrieval(self) -> bool:
        """Test report retrieval"""
        if not self.analysis_ids:
            print("\n⚠️ No analysis IDs to retrieve")
            return True
        
        print("\n" + "="*60)
        print("TEST: Retrieve Analysis Report")
        print("="*60)
        
        analysis_id = self.analysis_ids[0]
        print(f"Retrieving report for: {analysis_id}")
        
        try:
            response = requests.get(f"{self.base_url}/report/{analysis_id}")
            result = response.json()
            print(f"Status: {response.status_code}")
            print(f"Analysis ID: {result.get('analysis_id')}")
            
            if response.status_code == 200:
                print(f"Risk Score: {result['risk_score']['overall_score']}/100")
                print(f"Contributing Factors:")
                for factor in result['risk_score']['contributing_factors'][:3]:
                    print(f"  - {factor}")
            
            return response.status_code == 200
        except Exception as e:
            print(f"❌ Error: {e}")
            return False
    
    def test_statistics(self) -> bool:
        """Test statistics endpoint"""
        print("\n" + "="*60)
        print("TEST: Get Statistics")
        print("="*60)
        
        try:
            response = requests.get(f"{self.base_url}/stats")
            result = response.json()
            print(f"Status: {response.status_code}")
            print(f"Total Analyses: {result.get('total_analyses')}")
            print(f"Verdicts: {result.get('verdicts')}")
            
            return response.status_code == 200
        except Exception as e:
            print(f"❌ Error: {e}")
            return False
    
    def run_all_tests(self):
        """Run all tests and report results"""
        print("\n" + "█"*60)
        print("█" + " "*58 + "█")
        print("█" + "  API ENDPOINT TESTS".center(58) + "█")
        print("█" + " "*58 + "█")
        print("█"*60)
        
        tests = [
            ("Health Check", self.test_health),
            ("Message Analysis", self.test_message_analysis),
            ("Email Analysis", self.test_email_analysis),
            ("URL Analysis", self.test_url_analysis),
            ("Legitimate Message", self.test_legitimate_message),
            ("Report Retrieval", self.test_report_retrieval),
            ("Statistics", self.test_statistics),
        ]
        
        results = {}
        for test_name, test_func in tests:
            results[test_name] = test_func()
        
        # Summary
        print("\n" + "="*60)
        print("TEST SUMMARY")
        print("="*60)
        
        for test_name, result in results.items():
            status = "✅ PASS" if result else "❌ FAIL"
            print(f"{status} - {test_name}")
        
        passed = sum(1 for r in results.values() if r)
        total = len(results)
        
        print(f"\nPassed: {passed}/{total}")
        
        if passed == total:
            print("\n✅ All tests passed! API is working correctly.")
        else:
            print(f"\n⚠️ {total - passed} test(s) failed. Check API server.")


if __name__ == "__main__":
    import sys
    
    print("\nAttempting to connect to API at: " + API_BASE)
    
    tester = APITester()
    tester.run_all_tests()
    
    print("\n" + "="*60)
    print("To interact with API:")
    print("  - Swagger UI: http://localhost:8000/docs")
    print("  - ReDoc: http://localhost:8000/redoc")
    print("="*60 + "\n")
