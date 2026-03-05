import pynetbox
import subprocess
import os
import logging
import pandas as pd
from datetime import datetime
from dotenv import load_dotenv
from concurrent.futures import ThreadPoolExecutor

# Load secrets from .env file
load_dotenv()
TOKEN = os.getenv('NETBOX_TOKEN')

# Centralized logging configuration
logging.basicConfig(
    filename='audit.log', 
    level=logging.INFO, 
    format='%(asctime)s - %(levelname)s - %(message)s'
)

# API Initialization
nb = pynetbox.api(url='http://127.0.0.1:8000', token=TOKEN)

def audit_worker(vm):
    """Worker function for parallel security scanning and reporting"""
    try:
        logging.info(f"Audit started for: {vm.name}")
        
        # Security scan execution
        scan = subprocess.run(['nmap', '-p', '22,80', '127.0.0.1'], capture_output=True, text=True)
        status = "COMPLIANT" if "open" not in scan.stdout else "CRITICAL"
        
        # Updating NetBox comments
        vm.comments = f"Security Audit Status: {status}"
        vm.save()
        
        logging.info(f"Audit finished for: {vm.name} | Status: {status}")
        return {
            "VM_Name": vm.name, 
            "Status": status, 
            "Timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
    except Exception as e:
        logging.error(f"Error auditing {vm.name}: {str(e)}")
        return {
            "VM_Name": vm.name, 
            "Status": "ERROR", 
            "Timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }

# Main execution pipeline
try:
    vms = list(nb.virtualization.virtual_machines.filter(status='active'))
    print(f"--- Starting Parallel Security Audit: {len(vms)} Nodes ---")

    # Multi-threading for performance
    with ThreadPoolExecutor(max_workers=4) as executor:
        results = list(executor.map(audit_worker, vms))

    # Generating Excel Report
    df = pd.DataFrame(results)
    report_filename = f"Security_Report_{datetime.now().strftime('%Y%m%d')}.xlsx"
    df.to_excel(report_filename, index=False)
    
    print(f"Audit Complete. Report saved: {report_filename}")
    for item in results:
        print(f"Node: {item['VM_Name']} | Status: {item['Status']}")

except Exception as main_error:
    print(f"Critical System Error: {main_error}")
