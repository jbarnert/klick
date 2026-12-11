export namespace main {
	
	export class PathInfo {
	    path: string;
	    name: string;
	    isDir: boolean;
	    files: number;
	    size: number;
	
	    static createFrom(source: any = {}) {
	        return new PathInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.path = source["path"];
	        this.name = source["name"];
	        this.isDir = source["isDir"];
	        this.files = source["files"];
	        this.size = source["size"];
	    }
	}
	export class PeerDTO {
	    id: string;
	    name: string;
	    os: string;
	    addr: string;
	    short: string;
	
	    static createFrom(source: any = {}) {
	        return new PeerDTO(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.os = source["os"];
	        this.addr = source["addr"];
	        this.short = source["short"];
	    }
	}
	export class SelfInfo {
	    name: string;
	    fingerprint: string;
	    short: string;
	    downloadDir: string;
	    protection: string;
	
	    static createFrom(source: any = {}) {
	        return new SelfInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.fingerprint = source["fingerprint"];
	        this.short = source["short"];
	        this.downloadDir = source["downloadDir"];
	        this.protection = source["protection"];
	    }
	}
	export class StartupInfo {
	    state: string;
	    message: string;
	    keyFile: string;
	
	    static createFrom(source: any = {}) {
	        return new StartupInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.state = source["state"];
	        this.message = source["message"];
	        this.keyFile = source["keyFile"];
	    }
	}

}

