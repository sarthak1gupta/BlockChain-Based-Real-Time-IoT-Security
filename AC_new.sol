// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

contract IoTDeviceRegistry {
    struct Device {
        bytes32 deviceId;
        bytes32 publicKeyX;
        bytes32 publicKeyY;
        bytes32 macAddressHash;
        bytes32 firmwareHash;
        bool isActive;
        uint256 registeredAt;
        address registeredBy;
    }
    
    struct DataLog {
        bytes32 deviceId;
        bytes32 dataHash;
        uint256 timestamp;
        uint256 blockNumber;
    }
    
    mapping(bytes32 => Device) public devices;
    mapping(bytes32 => bool) public deviceExists;
    mapping(bytes32 => DataLog[]) public deviceLogs;
    mapping(address => bool) public administrators;
    
    // Gas optimization: Use mapping for O(1) device removal
    mapping(bytes32 => uint256) private deviceIndexes;
    bytes32[] public deviceList;
    
    address public owner;
    
    event DeviceRegistered(bytes32 indexed deviceId, address indexed registeredBy);
    event DeviceUnregistered(bytes32 indexed deviceId, address indexed unregisteredBy);
    event DeviceStatusUpdated(bytes32 indexed deviceId, bool isActive);
    event FirmwareUpdated(bytes32 indexed deviceId, bytes32 newFirmwareHash);
    event DataLogged(bytes32 indexed deviceId, bytes32 dataHash, uint256 timestamp);
    event AdminAdded(address indexed admin);
    event AdminRemoved(address indexed admin);
    
    modifier onlyOwner() {
        require(msg.sender == owner, "Only owner can call this function");
        _;
    }
    
    modifier onlyAdmin() {
        require(administrators[msg.sender] || msg.sender == owner, "Only administrators can call this function");
        _;
    }
    
    modifier deviceMustExist(bytes32 _deviceId) {
        require(deviceExists[_deviceId], "Device does not exist");
        _;
    }
    
    constructor() {
        owner = msg.sender;
        administrators[msg.sender] = true;
    }
    
    function addAdmin(address _admin) external onlyOwner {
        require(_admin != address(0), "Invalid admin address");
        administrators[_admin] = true;
        emit AdminAdded(_admin);
    }
    
    function removeAdmin(address _admin) external onlyOwner {
        require(_admin != owner, "Cannot remove owner");
        require(_admin != address(0), "Invalid admin address");
        administrators[_admin] = false;
        emit AdminRemoved(_admin);
    }
    
    function registerDevice(
        bytes32 _deviceId,
        bytes32 _publicKeyX,
        bytes32 _publicKeyY,
        bytes32 _macAddressHash,
        bytes32 _firmwareHash
    ) external onlyAdmin {
        require(!deviceExists[_deviceId], "Device already registered");
        require(_deviceId != bytes32(0), "Invalid device ID");
        require(_publicKeyX != bytes32(0) && _publicKeyY != bytes32(0), "Invalid public key");
        require(_macAddressHash != bytes32(0), "Invalid MAC address hash");
        require(_firmwareHash != bytes32(0), "Invalid firmware hash");
        
        devices[_deviceId] = Device({
            deviceId: _deviceId,
            publicKeyX: _publicKeyX,
            publicKeyY: _publicKeyY,
            macAddressHash: _macAddressHash,
            firmwareHash: _firmwareHash,
            isActive: true,
            registeredAt: block.timestamp,
            registeredBy: msg.sender
        });
        
        deviceExists[_deviceId] = true;
        
        // Gas optimization: Store index for efficient removal
        deviceIndexes[_deviceId] = deviceList.length;
        deviceList.push(_deviceId);
        
        emit DeviceRegistered(_deviceId, msg.sender);
    }
    
    function unregisterDevice(bytes32 _deviceId) external onlyAdmin deviceMustExist(_deviceId) {
        require(_deviceId != bytes32(0), "Invalid device ID");
        
        // Remove from devices mapping
        delete devices[_deviceId];
        deviceExists[_deviceId] = false;
        
        // Gas-efficient removal from deviceList array
        uint256 indexToRemove = deviceIndexes[_deviceId];
        uint256 lastIndex = deviceList.length - 1;
        
        if (indexToRemove != lastIndex) {
            // Move the last element to the position of the element to remove
            bytes32 lastDeviceId = deviceList[lastIndex];
            deviceList[indexToRemove] = lastDeviceId;
            deviceIndexes[lastDeviceId] = indexToRemove;
        }
        
        // Remove the last element
        deviceList.pop();
        delete deviceIndexes[_deviceId];
        
        // Clear device logs to free up storage and reduce gas costs
        delete deviceLogs[_deviceId];
        
        emit DeviceUnregistered(_deviceId, msg.sender);
    }
    
    function updateDeviceStatus(bytes32 _deviceId, bool _isActive) external onlyAdmin deviceMustExist(_deviceId) {
        require(_deviceId != bytes32(0), "Invalid device ID");
        devices[_deviceId].isActive = _isActive;
        emit DeviceStatusUpdated(_deviceId, _isActive);
    }
    
    function updateFirmwareHash(bytes32 _deviceId, bytes32 _newFirmwareHash) external onlyAdmin deviceMustExist(_deviceId) {
        require(_deviceId != bytes32(0), "Invalid device ID");
        require(_newFirmwareHash != bytes32(0), "Invalid firmware hash");
        devices[_deviceId].firmwareHash = _newFirmwareHash;
        emit FirmwareUpdated(_deviceId, _newFirmwareHash);
    }
    
    function logData(bytes32 _deviceId, bytes32 _dataHash) external onlyAdmin deviceMustExist(_deviceId) {
        require(_deviceId != bytes32(0), "Invalid device ID");
        require(devices[_deviceId].isActive, "Device is not active");
        require(_dataHash != bytes32(0), "Invalid data hash");
        
        // Gas optimization: Use storage reference instead of memory
        deviceLogs[_deviceId].push(DataLog({
            deviceId: _deviceId,
            dataHash: _dataHash,
            timestamp: block.timestamp,
            blockNumber: block.number
        }));
        
        emit DataLogged(_deviceId, _dataHash, block.timestamp);
    }
    
    function getDevice(bytes32 _deviceId) external view deviceMustExist(_deviceId) returns (Device memory) {
        return devices[_deviceId];
    }
    
    function getDevicePublicKey(bytes32 _deviceId) external view deviceMustExist(_deviceId) returns (bytes32, bytes32) {
        Device storage device = devices[_deviceId];
        return (device.publicKeyX, device.publicKeyY);
    }
    
    function getDeviceLogs(bytes32 _deviceId) external view deviceMustExist(_deviceId) returns (DataLog[] memory) {
        return deviceLogs[_deviceId];
    }
    
    function getDeviceLogsCount(bytes32 _deviceId) external view deviceMustExist(_deviceId) returns (uint256) {
        return deviceLogs[_deviceId].length;
    }
    
    function getDeviceLogsPaginated(
        bytes32 _deviceId, 
        uint256 _offset, 
        uint256 _limit
    ) external view deviceMustExist(_deviceId) returns (DataLog[] memory) {
        require(_limit > 0 && _limit <= 100, "Invalid limit"); // Gas optimization: Limit result size
        
        DataLog[] storage logs = deviceLogs[_deviceId];
        uint256 totalLogs = logs.length;
        
        if (_offset >= totalLogs) {
            return new DataLog[](0);
        }
        
        uint256 end = _offset + _limit;
        if (end > totalLogs) {
            end = totalLogs;
        }
        
        uint256 resultLength = end - _offset;
        DataLog[] memory result = new DataLog[](resultLength);
        
        for (uint256 i = 0; i < resultLength; i++) {
            result[i] = logs[_offset + i];
        }
        
        return result;
    }
    
    function getDeviceCount() external view returns (uint256) {
        return deviceList.length;
    }
    
    function getAllDevices() external view returns (bytes32[] memory) {
        return deviceList;
    }
    
    function getDevicesPaginated(uint256 _offset, uint256 _limit) external view returns (bytes32[] memory) {
        require(_limit > 0 && _limit <= 100, "Invalid limit"); // Gas optimization: Limit result size
        
        uint256 totalDevices = deviceList.length;
        
        if (_offset >= totalDevices) {
            return new bytes32[](0);
        }
        
        uint256 end = _offset + _limit;
        if (end > totalDevices) {
            end = totalDevices;
        }
        
        uint256 resultLength = end - _offset;
        bytes32[] memory result = new bytes32[](resultLength);
        
        for (uint256 i = 0; i < resultLength; i++) {
            result[i] = deviceList[_offset + i];
        }
        
        return result;
    }
    
    function isDeviceActive(bytes32 _deviceId) external view deviceMustExist(_deviceId) returns (bool) {
        return devices[_deviceId].isActive;
    }
    
    function verifyDeviceFirmware(bytes32 _deviceId, bytes32 _firmwareHash) external view deviceMustExist(_deviceId) returns (bool) {
        return devices[_deviceId].firmwareHash == _firmwareHash;
    }
    
    function isAdmin(address _address) external view returns (bool) {
        return administrators[_address];
    }
    
    // Utility function to convert string to bytes32
    function stringToBytes32(string memory _str) public pure returns (bytes32) {
        bytes memory strBytes = bytes(_str);
        require(strBytes.length <= 32, "String too long");
        
        bytes32 result;
        assembly {
            result := mload(add(_str, 32))
        }
        return result;
    }
    
    // Emergency function to transfer ownership
    function transferOwnership(address _newOwner) external onlyOwner {
        require(_newOwner != address(0), "Invalid new owner address");
        require(_newOwner != owner, "New owner is the same as current owner");
        
        // Remove old owner from administrators and add new owner
        administrators[owner] = false;
        administrators[_newOwner] = true;
        
        address oldOwner = owner;
        owner = _newOwner;
        
        emit AdminRemoved(oldOwner);
        emit AdminAdded(_newOwner);
    }
}