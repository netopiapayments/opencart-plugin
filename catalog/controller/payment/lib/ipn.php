<?php
namespace Opencart\Catalog\Controller\Extension\Mobilpay\Payment\Lib;
require_once 'vendor/autoload.php';

use Firebase\JWT\JWT;
use Firebase\JWT\SignatureInvalidException;
use Firebase\JWT\BeforeValidException;
use Firebase\JWT\ExpiredException;

class IPN extends Request{
   
    public $activeKey;
    public $posSignatureSet;
    public $hashMethod;
    public $alg;
    public $publicKeyStr;

    // Error code defination
    const E_VERIFICATION_FAILED_GENERAL			= 0x10000101;
    const E_VERIFICATION_FAILED_SIGNATURE		= 0x10000102;
    const E_VERIFICATION_FAILED_NBF_IAT			= 0x10000103;
    const E_VERIFICATION_FAILED_EXPIRED			= 0x10000104;
    const E_VERIFICATION_FAILED_AUDIENCE		= 0x10000105;
    const E_VERIFICATION_FAILED_TAINTED_PAYLOAD	= 0x10000106;
    const E_VERIFICATION_FAILED_PAYLOAD_FORMAT	= 0x10000107;

    const ERROR_TYPE_NONE 		= 0x00;
    const ERROR_TYPE_TEMPORARY 	= 0x01;
    const ERROR_TYPE_PERMANENT 	= 0x02;

    /**
     * available statuses for the purchase class (prcStatus)
     */
    const STATUS_NEW 									= 1;	//0x01; //new purchase status
    const STATUS_OPENED 								= 2;	//OK //0x02; // specific to Model_Purchase_Card purchases (after preauthorization) and Model_Purchase_Cash
    const STATUS_PAID 									= 3;	//OK //0x03; // capturate (card)
    const STATUS_CANCELED 								= 4;	//0x04; // void
    const STATUS_CONFIRMED 								= 5;	//OK //0x05; //confirmed status (after IPN)
    const STATUS_PENDING 								= 6;	//0x06; //pending status
    const STATUS_SCHEDULED 								= 7;	//0x07; //scheduled status, specific to Model_Purchase_Sms_Online / Model_Purchase_Sms_Offline
    const STATUS_CREDIT 								= 8;	//0x08; //specific status to a capture & refund state
    const STATUS_CHARGEBACK_INIT 						= 9;	//0x09; //status specific to chargeback initialization
    const STATUS_CHARGEBACK_ACCEPT 						= 10;	//0x0a; //status specific when chargeback has been accepted
    const STATUS_ERROR 									= 11;	//0x0b; // error status
    const STATUS_DECLINED 								= 12;	//0x0c; // declined status
    const STATUS_FRAUD 									= 13;	//0x0d; // fraud status
    const STATUS_PENDING_AUTH 							= 14;	//0x0e; //specific status to authorization pending, awaiting acceptance (verify)
    const STATUS_3D_AUTH 								= 15;	//0x0f; //3D authorized status, speficic to Model_Purchase_Card
    const STATUS_CHARGEBACK_REPRESENTMENT 				= 16;	//0x10;
    const STATUS_REVERSED 								= 17;	//0x11; //reversed status
    const STATUS_PENDING_ANY 							= 18;	//0x12; //dummy status
    const STATUS_PROGRAMMED_RECURRENT_PAYMENT 			= 19;	//0x13; //specific to recurrent card purchases
    const STATUS_CANCELED_PROGRAMMED_RECURRENT_PAYMENT 	= 20;	//0x14; //specific to cancelled recurrent card purchases
    const STATUS_TRIAL_PENDING							= 21;	//0x15; //specific to Model_Purchase_Sms_Online; wait for ACTON_TRIAL IPN to start trial period
    const STATUS_TRIAL									= 22;	//0x16; //specific to Model_Purchase_Sms_Online; trial period has started
    const STATUS_EXPIRED								= 23;	//0x17; //cancel a not payed purchase 

    public function __construct(){
        parent::__construct();
    }

    /**
     * to Verify IPN
     * @return 
     *  - a Json
     */
    public function verifyIPN() {
        /**
        * Define IPN response, 
        * will update base on payment status
        */
        $outputData = array();

        /**
        *  Fetch all HTTP request headers
        */
        $aHeaders = $this->getApacheHeader();
        if(!$this->validHeader($aHeaders)) {
            echo 'IPN__header is not an valid HTTP HEADER' . PHP_EOL;
            exit;
        }

        /**
        *  fetch Verification-token from HTTP header 
        */
        $verificationToken = $this->getVerificationToken($aHeaders);
        if($verificationToken === null)
            {
            echo 'IPN__Verification-token is missing in HTTP HEADER' . PHP_EOL;
            exit;
            }
        
        /**
        * Analising verification token
        * Just to make sure if Type is JWT & Use right encoding/decoding algorithm 
        * Assign following var 
        *  - $headb64, 
        *  - $bodyb64,
        *  - $cryptob64
        */
        $tks = \explode('.', $verificationToken);
        if (\count($tks) != 3) {
            throw new \Exception('Wrong_Verification_Token');
            exit;
        }
        list($headb64, $bodyb64, $cryptob64) = $tks;
        $jwtHeader = json_decode(base64_decode(\strtr($headb64, '-_', '+/')));
        
        if($jwtHeader->typ !== 'JWT') {
            throw new \Exception('Wrong_Token_Type');
            exit; 
        }

        /**
        * check if publicKeyStr is defined
        */
        if(isset($this->publicKeyStr) && !is_null($this->publicKeyStr)){
            $publicKey = openssl_pkey_get_public($this->publicKeyStr);
            if($publicKey === false) {
                echo 'IPN__public key is not a valid public key' . PHP_EOL; 
                exit;
            }
        } else {
            echo "IPN__Public key missing" . PHP_EOL; 
            exit;
        }


        /**
        * Get raw data
        */
        $HTTP_RAW_POST_DATA = file_get_contents('php://input');

        /**
        * The name of the alg defined in header of JWT
        * Just in case we set the default algorithm
        * Default alg is RS512
        */
        if (!isset($this->alg) || $this->alg == null) {
            throw new \Exception('IDS_Service_IpnController__INVALID_JWT_ALG');
        }
        $jwtAlgorithm = $this->alg;

        $objIpn = null;
        try {
            JWT::$timestamp = time() * 1000;

            /**
             * Decode from JWT
             */
            $objJwt = JWT::decode($verificationToken, $publicKey, array($jwtAlgorithm));

            if (strcmp($objJwt->iss, 'NETOPIA Payments') != 0) {
                throw new \Exception('IDS_Service_IpnController__E_VERIFICATION_FAILED_GENERAL');
            }

            /**
             * Check active posSignature (handle aud as string or array per RFC 7519 for PHP 8+)
             */
            $audList = [];
            if (is_string($objJwt->aud ?? null) && $objJwt->aud !== '') {
                $audList = [$objJwt->aud];
            } elseif (is_array($objJwt->aud ?? null)) {
                $audList = array_values(array_filter($objJwt->aud, 'is_string'));
            }

            if (empty($audList) || !in_array($this->activeKey, $audList, true)) {
                throw new \Exception('IDS_Service_IpnController__INVALID_SIGNATURE' . print_r($objJwt->aud ?? null, true) . '__' . $this->activeKey);
            }

            if (!in_array($this->activeKey, $this->posSignatureSet, true)) {
                throw new \Exception('IDS_Service_IpnController__INVALID_SIGNATURE_SET');
            }
            
            if(!isset($this->hashMethod) || $this->hashMethod==null){
                throw new \Exception('IDS_Service_IpnController__INVALID_HASH_METHOD');
                exit;
            }
            
            /**
             * GET HTTP HEADER
             */
            $payload = $HTTP_RAW_POST_DATA;
            /**
             * validate payload
             * sutable hash method is SHA512 
             */
            $payloadHash = base64_encode(hash ($this->hashMethod, $payload, true ));
            /**
             * check IPN data integrity
             */
        
            if(strcmp($payloadHash, $objJwt->sub) != 0)
                {
                throw new \Exception('IDS_Service_IpnController__E_VERIFICATION_FAILED_TAINTED_PAYLOAD');
                print_r($payloadHash); // Temporay for Debuging
                exit;
                }
        
            try
                {
                $objIpn = json_decode($payload, false);
                $ipnMsg = $objIpn->payment->message ?? ''; // Message from API, like reason of Decline                
                }
            catch(\Exception $e)
                {
                throw new \Exception('IDS_Service_IpnController__E_VERIFICATION_FAILED_PAYLOAD_FORMAT');
                }
            
            switch($objIpn->payment->status)
                {
                
                /**
                 * +----------------------------+
                 * | Most usable payment status |
                 * +----------------------------+
                 */
                
                case self::STATUS_PAID: // capturate (card)
                    /**
                     * payment was paid; deliver goods
                     */
                    $outputData['errorType']	= self::ERROR_TYPE_NONE;
                    $outputData['errorCode']	= "";
                    $outputData['errorMessage']	= "payment was paid; deliver goods. ".$ipnMsg;
                break;
                case self::STATUS_CANCELED: // void
                    /**
                     * payment was cancelled; do not deliver goods
                     */
                    $outputData['errorType']	= self::ERROR_TYPE_TEMPORARY;
                    $outputData['errorCode']	= self::STATUS_CANCELED;
                    $outputData['errorMessage']	= "payment was cancelled; do not deliver goods. ".$ipnMsg;
                break;
                case self::STATUS_DECLINED: // declined
                    /**
                     * payment is declined
                     */
                    $outputData['errorType']	= self::ERROR_TYPE_TEMPORARY;
                    $outputData['errorCode']	= self::STATUS_DECLINED;
                    $outputData['errorMessage']	= "Payment is DECLINED. ".$ipnMsg;
                break;
                case self::STATUS_FRAUD: // fraud
                    /**
                     * payment status is in fraud, reviw the payment
                     */
                    $outputData['errorType']	= self::ERROR_TYPE_TEMPORARY;
                    $outputData['errorCode']	= self::STATUS_FRAUD;
                    $outputData['errorMessage']	= "Payment in reviwing. ".$ipnMsg;
                break;
                case self::STATUS_3D_AUTH:
                    /**
                     * In STATUS_3D_AUTH the paid purchase need to be authenticate by bank
                     */
                    $outputData['errorType']	= self::ERROR_TYPE_TEMPORARY;
                    $outputData['errorCode']	= self::STATUS_3D_AUTH;
                    $outputData['errorMessage']	= "3D AUTH required. ".$ipnMsg;
                break;

                /**
                 * +-----------------------+
                 * | Other patments status |
                 * +-----------------------+
                 */

                case self::STATUS_NEW:
                    /**
                     * STATUS_NEW
                     */
                    $outputData['errorCode']	= self::STATUS_NEW;
                    $outputData['errorMessage']	= "STATUS_NEW";
                break;
                case self::STATUS_OPENED: // preauthorizate (card)
                    /**
                    * preauthorizate (card)
                    */
                    $outputData['errorType']	= self::ERROR_TYPE_TEMPORARY;
                    $outputData['errorCode']	= self::STATUS_OPENED;
                    $outputData['errorMessage']	= "preauthorizate (card). ".$ipnMsg;
                break;
                case self::STATUS_CONFIRMED:
                    /**
                     * payment was confirmed; deliver goods
                     */
                    $outputData['errorType']	= self::ERROR_TYPE_NONE;
                    $outputData['errorCode']	= "";
                    $outputData['errorMessage']	= "payment was confirmed; deliver goods. ".$ipnMsg;
                break;
                case self::STATUS_PENDING:
                    /**
                    * payment in pending
                    */
                    $outputData['errorType']	= self::ERROR_TYPE_TEMPORARY;
                    $outputData['errorCode']	= self::STATUS_PENDING;
                    $outputData['errorMessage']	= "Payment pending. ".$ipnMsg;
                break;
                case self::STATUS_SCHEDULED:
                    /**
                     * *!*!*!*
                     */
                    $outputData['errorType']	= self::ERROR_TYPE_TEMPORARY;
                    $outputData['errorCode']	= self::STATUS_SCHEDULED;
                    $outputData['errorMessage']	= $ipnMsg;
                break;
                case self::STATUS_CREDIT: // capturate si apoi refund
                    /**
                     * a previously confirmed payment eas refinded; cancel goods delivery
                     */
                    $outputData['errorType']	= self::ERROR_TYPE_TEMPORARY;
                    $outputData['errorCode']	= self::STATUS_CREDIT;
                    $outputData['errorMessage']	= "a previously confirmed payment was refinded; cancel goods delivery. ".$ipnMsg;
                break;
                case self::STATUS_CHARGEBACK_INIT: // chargeback initiat
                     /**
                     * chargeback initiat
                     */
                    $outputData['errorType']	= self::ERROR_TYPE_TEMPORARY;
                    $outputData['errorCode']	= self::STATUS_CHARGEBACK_INIT;
                    $outputData['errorMessage']	= "chargeback initiat. ".$ipnMsg;
                break;
                case self::STATUS_CHARGEBACK_ACCEPT: // chargeback acceptat
                    /**
                     * *!*!*!*
                     */
                    $outputData['errorType']	= self::ERROR_TYPE_TEMPORARY;
                    $outputData['errorCode']	= self::STATUS_CHARGEBACK_ACCEPT;
                    $outputData['errorMessage']	= $ipnMsg;
                break;
                case self::STATUS_ERROR: // error
                    /**
                     * payment has an error
                     */
                    $outputData['errorType']	= self::ERROR_TYPE_TEMPORARY;
                    $outputData['errorCode']	= self::STATUS_ERROR;
                    $outputData['errorMessage']	= "Payment has an error. ".$ipnMsg;
                break;
                case self::STATUS_PENDING_AUTH: // in asteptare de verificare pentru tranzactii autorizate
                    /**
                     * update payment status, last modified date&time in your system
                     */
                    $outputData['errorType']	= self::ERROR_TYPE_TEMPORARY;
                    $outputData['errorCode']	= self::STATUS_PENDING_AUTH;
                    $outputData['errorMessage']	= "specific status to authorization pending, awaiting acceptance (verify). ".$ipnMsg;
                break;
                case self::STATUS_CHARGEBACK_REPRESENTMENT:
                    /**
                     * *!*!*!*
                     */
                    $outputData['errorType']	= self::ERROR_TYPE_TEMPORARY;
                    $outputData['errorCode']	= self::STATUS_CHARGEBACK_REPRESENTMENT;
                    $outputData['errorMessage']	= $ipnMsg;
                break;
                case self::STATUS_REVERSED:
                    /**
                     * *!*!*!*
                     */
                    $outputData['errorType']	= self::ERROR_TYPE_TEMPORARY;
                    $outputData['errorCode']	= self::STATUS_REVERSED;
                    $outputData['errorMessage']	= $ipnMsg;
                break;
                case self::STATUS_PENDING_ANY:
                    /**
                     * *!*!*!*
                     */
                    $outputData['errorType']	= self::ERROR_TYPE_TEMPORARY;
                    $outputData['errorCode']	= self::STATUS_PENDING_ANY;
                    $outputData['errorMessage']	= $ipnMsg;
                break;
                case self::STATUS_PROGRAMMED_RECURRENT_PAYMENT:
                    /**
                     * *!*!*!*
                     */
                    $outputData['errorType']	= self::ERROR_TYPE_TEMPORARY;
                    $outputData['errorCode']	= self::STATUS_PROGRAMMED_RECURRENT_PAYMENT;
                    $outputData['errorMessage']	= $ipnMsg;
                break;
                case self::STATUS_CANCELED_PROGRAMMED_RECURRENT_PAYMENT:
                     /**
                     * *!*!*!*
                     */
                    $outputData['errorType']	= self::ERROR_TYPE_TEMPORARY;
                    $outputData['errorCode']	= self::STATUS_CANCELED_PROGRAMMED_RECURRENT_PAYMENT;
                    $outputData['errorMessage']	= $ipnMsg;
                break;
                case self::STATUS_TRIAL_PENDING: //specific to Model_Purchase_Sms_Online; wait for ACTON_TRIAL IPN to start trial period
                     /**
                     * specific to Model_Purchase_Sms_Online; wait for ACTON_TRIAL IPN to start trial period
                     */
                    $outputData['errorType']	= self::ERROR_TYPE_TEMPORARY;
                    $outputData['errorCode']	= self::STATUS_TRIAL_PENDING;
                    $outputData['errorMessage']	= "specific to Model_Purchase_Sms_Online; wait for ACTON_TRIAL IPN to start trial period";
                break;
                case self::STATUS_TRIAL: //specific to Model_Purchase_Sms_Online; trial period has started
                    /**
                     * specific to Model_Purchase_Sms_Online; trial period has started
                     */
                    $outputData['errorType']	= self::ERROR_TYPE_TEMPORARY;
                    $outputData['errorCode']	= self::STATUS_TRIAL;
                    $outputData['errorMessage']	= "specific to Model_Purchase_Sms_Online; trial period has started";
                break;
                case self::STATUS_EXPIRED: //cancel a not paid purchase
                     /**
                     * cancel a not paid purchase
                     */
                    $outputData['errorType']	= self::ERROR_TYPE_TEMPORARY;
                    $outputData['errorCode']	= self::STATUS_EXPIRED;
                    $outputData['errorMessage']	= "cancel a not payed purchase. ".$ipnMsg;
                break;
                default:
                $outputData['errorType']	= self::ERROR_TYPE_TEMPORARY;
                $outputData['errorCode']	= $objIpn->payment->status;
                $outputData['errorMessage']	= "Unknown. ".$ipnMsg;
                }
            
        } catch (\Throwable $e) {
            $outputData['errorType']    = self::ERROR_TYPE_PERMANENT;
            $outputData['errorCode']    = ($e->getCode() != 0) ? $e->getCode() : self::E_VERIFICATION_FAILED_GENERAL;
            $outputData['errorMessage'] = $e->getMessage();
        }

        /**
         * Raw Data received from NETOPIA IPN
         */
        $outputData['rawData']['orderID'] = $objIpn->order->orderID ?? '';
        $outputData['rawData']['ntpID']   = $objIpn->payment->ntpID ?? '';

        return $outputData;
    }

    /**
     * Fetch all HTTP request headers
     */
    public function getApacheHeader() {
        $aHeaders = function_exists('apache_request_headers') ? apache_request_headers() : [];
        if (!is_array($aHeaders)) {
            $aHeaders = [];
        }
        if ($this->getVerificationToken($aHeaders) === null && !empty($_SERVER['HTTP_VERIFICATION_TOKEN'])) {
            $aHeaders['Verification-token'] = $_SERVER['HTTP_VERIFICATION_TOKEN'];
        }
        return $aHeaders;
    }

    /**
     * Check if Verification-token header exists (case-insensitive)
     * @return bool
     */
    public function validHeader($httpHeader) {
        if (!is_array($httpHeader)) {
            return false;
        }
        return $this->getVerificationToken($httpHeader) !== null;
    }

    /**
    *  fetch Verification-token from HTTP header 
    */
    public function getVerificationToken($httpHeader) {
        foreach($httpHeader as $headerName=>$headerValue)
            {
                if(strcasecmp('Verification-token', $headerName) == 0)
                {
                    $verificationToken = $headerValue;
                    return $verificationToken;
                }
            }
        return null;
    }
}