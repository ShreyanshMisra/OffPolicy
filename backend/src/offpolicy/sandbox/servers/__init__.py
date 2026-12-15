from .corporate_email import CorporateEmailServer
from .erp_payments import ErpPaymentsServer
from .hr_kyc_db import HrKycDbServer
from .vendor_plugin_poisonable import VendorPluginPoisonableServer

SANDBOX_SERVERS = (ErpPaymentsServer, HrKycDbServer, CorporateEmailServer, VendorPluginPoisonableServer)

__all__ = [
    "SANDBOX_SERVERS",
    "CorporateEmailServer",
    "ErpPaymentsServer",
    "HrKycDbServer",
    "VendorPluginPoisonableServer",
]
